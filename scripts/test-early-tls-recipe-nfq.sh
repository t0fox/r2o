#!/bin/sh
set -eu

scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$scripts/nfq-test-ready.sh"
: "${R2OD_BIN:?путь к r2o-datapath}"
: "${R2O_ORDER_TEST_BIN:?путь к тестовому контроллеру}"

lab=$(mktemp -d /tmp/r2o-early-recipe.XXXXXX)
router=r2o-recipe-r-$$
peer=r2o-recipe-p-$$
lan=r2o-recipe-l-$$
queue=65513
port=443
datapath=
server=
cleanup() {
    status=$?
    trap - EXIT INT TERM
    if [ "$status" -ne 0 ]; then
        ip netns exec "$peer" nft list ruleset >&2 || true
    fi
    for pid in "$datapath" "$server"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    ip netns del "$peer" 2>/dev/null || true
    ip netns del "$router" 2>/dev/null || true
    ip netns del "$lan" 2>/dev/null || true
    if [ "$status" -ne 0 ]; then
        for log in "$lab"/*.log; do
            tail -n 40 "$log" >&2
        done
    fi
    rm -rf -- "$lab"
    exit "$status"
}
trap cleanup EXIT INT TERM

ip netns add "$router"
ip netns add "$peer"
ip netns add "$lan"
ip link add lab0 netns "$router" type veth peer name lab1 netns "$peer"
ip -n "$router" addr add 198.51.100.1/24 dev lab0
ip -n "$peer" addr add 198.51.100.2/24 dev lab1
ip -n "$peer" addr add 198.51.100.3/32 dev lab1
ip -n "$router" link set lab0 up
ip -n "$peer" link set lab1 up
ip -n "$router" route add default via 198.51.100.2 dev lab0
ip -n "$router" link set lo up
ip -n "$peer" link set lo up
ip link add lab2 netns "$router" type veth peer name lab3 netns "$lan"
ip -n "$router" addr add 203.0.113.1/30 dev lab2
ip -n "$lan" addr add 203.0.113.2/30 dev lab3
ip -n "$router" link set lab2 up
ip -n "$lan" link set lab3 up
ip -n "$lan" link set lo up
ip -n "$lan" route add default via 203.0.113.1
ip -n "$peer" route add 203.0.113.0/30 via 198.51.100.1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$router" sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec "$lan" sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec "$router" nft -f - <<EOF
table ip r2o_recipe_probe {
    chain outgoing {
        type filter hook postrouting priority mangle; policy accept;
        oifname "lab0" meta mark != 45 tcp dport $port counter queue num $queue
    }
    chain incoming {
        type filter hook input priority mangle; policy accept;
        iifname "lab0" tcp sport $port counter queue num $queue
    }
}
EOF
# На локальном стенде цель отвергает крупное приветствие и принимает короткие сегменты.
ip netns exec "$peer" nft -f - <<EOF
table ip recipe_tls_peer {
    chain incoming {
        type filter hook input priority filter; policy accept;
        tcp dport $port ip length > 500 counter reject with tcp reset
    }
}
EOF
if [ "${R2O_EARLY_RECIPE_HISTORY_MODE:-}" = initial ]; then
    # Лабораторный фильтр запоминает короткую вставку до проверки TCP-контрольной суммы.
    ip netns exec "$peer" nft -f - <<EOF
add set ip recipe_tls_peer initial_seen { type inet_service; flags dynamic,timeout; timeout 2s; }
insert rule ip recipe_tls_peer incoming tcp dport $port ip length > 500 tcp sport @initial_seen accept
insert rule ip recipe_tls_peer incoming tcp dport $port ip length 104-128 tcp flags & (syn | rst | fin) == 0 update @initial_seen { tcp sport } accept
EOF
fi
openssl req -config /dev/null -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj /CN=order.example.com -addext 'subjectAltName=DNS:order.example.com,DNS:other.example.com' \
    -keyout "$lab/key.pem" -out "$lab/cert.pem" >"$lab/cert.log" 2>&1
ip netns exec "$peer" python3 -u - "$port" "$lab" >"$lab/peer.log" 2>&1 <<'PY' &
from pathlib import Path
import socket
import ssl
import sys
import threading
import os
import time

port, lab = int(sys.argv[1]), Path(sys.argv[2])
delay = float(os.environ.get('R2O_EARLY_RECIPE_SERVER_DELAY', '0'))
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(lab / 'cert.pem', lab / 'key.pem')

def exchange(client, source):
    with client:
        client.settimeout(4)
        try:
            print(source, 'accept')
            if delay:
                time.sleep(delay)
            with context.wrap_socket(client, server_side=True) as tls:
                print(source, tls.version(), 'handshake')
                request = tls.makefile('rb').readline()
                if request.startswith(b'GET '):
                    tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norder-ok\n')
                    print(source, 'HTTP 200')
        except OSError as error:
            print(source, type(error).__name__, str(error))

with socket.socket() as listener:
    listener.bind(('0.0.0.0', port))
    listener.listen()
    while True:
        client, source = listener.accept()
        threading.Thread(target=exchange, args=(client, source), daemon=True).start()
PY
server=$!
attempt=0
until ip netns exec "$peer" ss -ltn | grep -q ":$port "; do
    if ! kill -0 "$server" 2>/dev/null || [ "$attempt" -ge 50 ]; then exit 1; fi
    attempt=$((attempt + 1))
    sleep 0.1
done

start_datapath() {
    ip netns exec "$router" "$R2OD_BIN" --family ipv4 --mode apply --controller-only \
        --queue "$queue" --mark 45 --probe-mark 291 --control "$lab/dp.sock" >"$lab/datapath-$1.log" 2>&1 &
    datapath=$!
    r2o_wait_nfq "$router" "$datapath" "$queue" "$lab/dp.sock" "$lab/nfq-$1.log"
}
check_lan() {
    ip netns exec "$lan" env R2O_EARLY_RECIPE_DESTINATION="$1:$port" \
        R2O_EARLY_RECIPE_EXPECTED="$2" R2O_EARLY_RECIPE_CLIENT_HOST="${3:-order.example.com}" \
        "$R2O_ORDER_TEST_BIN" --ignored --exact tcp_order_live::early_recipe_lan_scope_nfq --nocapture
}
start_datapath original
ip netns exec "$router" env R2O_DEBUG_APPLIED=1 R2O_EARLY_RECIPE_LAB="$lab" R2O_EARLY_RECIPE_LAN_NS="$lan" \
    "$R2O_ORDER_TEST_BIN" --ignored --exact tcp_order_live::early_recipe_worker_nfq --nocapture
if [ "${R2O_EARLY_RECIPE_PROOF_ONLY:-0}" = 1 ]; then exit 0; fi
check_lan 198.51.100.2 yes
check_lan 198.51.100.3 no
check_lan 198.51.100.2 no other.example.com
ip netns exec "$lan" sysctl -qw net.ipv4.tcp_timestamps=0
check_lan 198.51.100.2 no
ip netns exec "$lan" sysctl -qw net.ipv4.tcp_timestamps=1
kill -TERM "$datapath"
wait "$datapath"
datapath=
start_datapath restarted
ip netns exec "$router" env R2O_EARLY_RECIPE_LAB="$lab" R2O_EARLY_RECIPE_PHASE=restore \
    "$R2O_ORDER_TEST_BIN" --ignored --exact tcp_order_live::early_recipe_worker_nfq --nocapture
check_lan 198.51.100.2 yes
check_lan 198.51.100.3 no
echo 'R2O_EARLY_RESTORE verified=true'
ip netns exec "$peer" sysctl -qw net.ipv4.tcp_timestamps=0
ip netns exec "$router" env R2O_EARLY_RECIPE_LAB="$lab" R2O_EARLY_RECIPE_PHASE=refuse R2O_EARLY_RECIPE_LAN_NS="$lan" \
    "$R2O_ORDER_TEST_BIN" --ignored --exact tcp_order_live::early_recipe_worker_nfq --nocapture
