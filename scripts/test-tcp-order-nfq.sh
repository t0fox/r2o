#!/bin/sh
set -eu

scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$scripts/nfq-test-ready.sh"
. "$scripts/qemu-platform/measure-discovery.sh"
: "${R2OD_BIN:?path to r2o-datapath}"
: "${R2O_ORDER_TEST_BIN:?path to the compiled controller test binary}"
router=r2o-order-r-$$
peer=r2o-order-p-$$
lan=r2o-order-l-$$
queue=65514
port=18443
case_order=${R2O_ORDER_TEST_CASE_ORDER:-recipe-first}
case "$case_order" in recipe-first|control-first) ;; *) exit 2 ;; esac
work=$(mktemp -d /tmp/r2o-order.XXXXXX)
dp=
server=

cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    for pid in "$dp" "$server"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid"
            if wait "$pid"; then :; fi
        fi
    done
    for ns in "$lan" "$peer" "$router"; do
        if [ -e "/run/netns/$ns" ]; then ip netns del "$ns"; fi
    done
    if [ "$status" -eq 0 ]; then
        rm -rf "$work"
    else
        for log in "$work"/*.log; do
            if [ -f "$log" ]; then tail -n 65 "$log" >&2; fi
        done
        echo "TCP order fixture logs: $work" >&2
    fi
    exit "$status"
}
trap cleanup EXIT HUP INT TERM

for ns in "$router" "$peer" "$lan"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip link add r0s netns "$router" type veth peer name s0 netns "$peer"
ip -n "$router" addr add 198.51.100.1/24 dev r0s
ip -n "$peer" addr add 198.51.100.2/24 dev s0
ip -n "$peer" addr add 198.51.100.3/32 dev s0
ip -n "$router" link set r0s up
ip -n "$peer" link set s0 up
ip -n "$router" route add default via 198.51.100.2
ip link add r0l netns "$router" type veth peer name c0 netns "$lan"
ip -n "$router" addr add 203.0.113.1/30 dev r0l
ip -n "$lan" addr add 203.0.113.2/30 dev c0
ip -n "$router" link set r0l up
ip -n "$lan" link set c0 up
ip -n "$lan" route add default via 203.0.113.1
ip -n "$peer" route add 203.0.113.0/30 via 198.51.100.1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$router" sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec "$lan" sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec "$router" nft -f - <<EOF
table ip r2o_order_test {
    chain outgoing {
        type filter hook postrouting priority mangle; policy accept;
        oifname "r0s" meta mark != 45 tcp dport $port counter queue num $queue
    }
    chain incoming {
        type filter hook input priority mangle; policy accept;
        iifname "r0s" tcp sport $port counter queue num $queue
    }
}
EOF
openssl req -config /dev/null -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=order.example.com \
    -addext 'subjectAltName=DNS:order.example.com,DNS:followup.example.net' \
    -keyout "$work/key.pem" -out "$work/cert.pem" \
    >"$work/cert.log" 2>&1

run_phase() {
    ip netns exec "${2:-$router}" env R2O_ORDER_TEST_PHASE="$1" R2O_ORDER_TEST_DIR="$work" \
        "$R2O_ORDER_TEST_BIN" --ignored --exact tcp_order_live::tcp_order_nfq_lifecycle --nocapture
}
run_phase prepare
run_phase prepare-new

# Observe TCP sequence ranges at the receiving interface before asking the
# kernel's ordinary TCP stack and Python SSL to do a full HTTPS exchange.
ip netns exec "$peer" python3 -u - "$port" "$work" "$case_order" >"$work/server.log" 2>&1 <<'PY' &
from pathlib import Path
import socket
import ssl
import struct
import sys

port, work = int(sys.argv[1]), Path(sys.argv[2])
def cases(suffix):
    cut, end = map(int, (work / f'ranges{suffix}').read_text().split())
    return [(suffix, ranges, allow) for ranges, allow in
            [([0, cut], False), ([cut, 0], False), ([0, end, cut], True)]]

cut, _ = map(int, (work / 'ranges').read_text().split())
old = cases('')
new = cases('-new')
lan = ('-new', new[-1][1], 'lan')
recipe = [new[-1], ('-new', new[-1][1], None), lan]
control = new + [lan]
followups = recipe + control if sys.argv[3] == 'recipe-first' else control + recipe
reverse_only = ('', old[1][1], True)
expected_cases = old + [old[-1], ('', [0, cut], True)] + followups
expected_cases += [old[1], reverse_only, old[1], old[2], old[1]]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(work / 'cert.pem', work / 'key.pem')
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as trace, socket.socket() as listener:
    trace.bind(('s0', 0x0800))
    trace.settimeout(8)
    listener.bind(('0.0.0.0', port))
    listener.listen()
    listener.settimeout(8)
    print('ready')
    for suffix, expected, allow in expected_cases:
        total = (work / f'hello{suffix}').stat().st_size
        destination = '198.51.100.3' if suffix else '198.51.100.2'
        client, source = listener.accept()
        with client:
            assert client.getsockname()[0] == destination
            assert (source[0] == '203.0.113.2') == (allow == 'lan')
            base = None
            seen = []
            delivered = 0
            while delivered < total:
                packet = trace.recv(65535)
                if len(packet) < 40 or packet[9] != 6 or packet[16:20] != socket.inet_aton(destination):
                    continue
                ip_len = (packet[0] & 15) * 4
                sport, dport, seq = struct.unpack_from('!HHI', packet, ip_len)
                if (sport, dport) != (source[1], port):
                    continue
                tcp_len = (packet[ip_len + 12] >> 4) * 4
                flags = packet[ip_len + 13]
                if flags & 2:
                    base = (seq + 1) & 0xffffffff
                payload_size = len(packet) - ip_len - tcp_len
                if payload_size and base is not None:
                    seen.append((seq - base) & 0xffffffff)
                    delivered += payload_size
            assert delivered == total and seen == expected, (seen, expected, delivered, total)
            print(f'TCP ranges={seen}, HTTPS allowed={allow}')
            if allow is False:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                continue
            client.settimeout(5)
            try:
                with context.wrap_socket(client, server_side=True) as tls:
                    request = tls.makefile('rb').readline()
                    assert allow in (True, 'lan') and request.startswith(b'GET / '), request
                    tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norder-ok\n')
            except OSError:
                # The ClientHello proof stops when ServerHello arrives.
                if allow is not None:
                    raise
PY
server=$!
attempt=0
until grep -q '^ready$' "$work/server.log"; do
    if ! kill -0 "$server" 2>/dev/null || [ "$attempt" -ge 50 ]; then exit 1; fi
    sleep 0.1
    attempt=$((attempt + 1))
done

start_datapath() {
    ip netns exec "$router" "$R2OD_BIN" --family ipv4 --mode apply --controller-only \
        --queue "$queue" --mark 45 --probe-mark 291 --control "$work/dp.sock" >"$work/dp-$1.log" 2>&1 &
    dp=$!
    r2o_wait_nfq "$router" "$dp" "$queue" "$work/dp.sock" "$work/nfq-$1.log"
}
stop_datapath() {
    kill -TERM "$dp"
    wait "$dp"
    dp=
}

start_datapath learn
run_phase learn
stop_datapath
start_datapath reuse
run_phase reuse
run_phase direct
stop_datapath
cp "$work/catalog.json" "$work/catalog-before-followup.json"
cp "$work/catalog.outcomes.json" "$work/outcomes-before-followup.json"
run_followup() {
    cp "$work/catalog-before-followup.json" "$work/catalog.json"
    cp "$work/outcomes-before-followup.json" "$work/catalog.outcomes.json"
    if [ "$1" = without-recipe ]; then
        if [ "${R2O_ORDER_TEST_EMPTY_HISTORY:-0}" = 1 ]; then
            printf '[]\n' >"$work/catalog.outcomes.json"
        else
            python3 - "$work/catalog.outcomes.json" <<'PY'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
rows = json.loads(path.read_text())
assert sum(row.pop('recipe_hint', None) is not None for row in rows) == 1
path.write_text(json.dumps(rows))
PY
        fi
    fi
    start_datapath "$1"
    started=$(discovery_clock_cs)
    run_phase "$1"
    stop_datapath
    start_datapath "$1-lan"
    run_phase install
    run_phase lan-request "$lan"
    printf 'FOLLOWUP_LAN_PASS mode=%s ready_events=%s elapsed_cs=%s\n' \
        "$1" "${R2O_ORDER_TEST_READY_EVENTS:-0}" "$(($(discovery_clock_cs) - started))"
    stop_datapath
}
if [ "$case_order" = recipe-first ]; then
    run_followup recipe
    run_followup without-recipe
else
    run_followup without-recipe
    run_followup recipe
fi
for phase in skipped-forward reverse-alone forward-rejected forward-other-route; do
    start_datapath "$phase"
    run_phase "$phase"
    stop_datapath
done
wait "$server"
server=
cat "$work/server.log"
