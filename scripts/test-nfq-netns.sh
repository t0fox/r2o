#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/target"}
BUILD_DEFAULT_BINARIES=0
if [ "${R2OD_BIN+x}" != x ] || [ "${R2OC_BIN+x}" != x ]; then
    BUILD_DEFAULT_BINARIES=1
fi
R2OD_BIN=${R2OD_BIN:-"$TARGET_DIR/release/r2o-datapath"}
R2OC_BIN=${R2OC_BIN:-"$TARGET_DIR/release/r2o-controller"}
FIXTURE="$ROOT/crates/r2o-core/tests/fixtures/quic_v1_initial.bin"
EXPECTED_SHA256=f809a9eb845c020192bfc4a4b83ff19ffc85ecbb8e458deca8c480cda5d2d6e3
QUEUE=65530
TCP_QUEUE=65527
TCP_MARK=21074
TCP6_QUEUE=65526
TCP6_MARK=21075
IPV6_NAT_QUEUE=65517
FAILOPEN_QUEUE=65516
NO_FAIL_OPEN_QUEUE=65515
FAILOPEN_PORT=4460
NO_FAIL_OPEN_PORT=4461
FAILOPEN6_QUEUE=65514
NO_FAIL_OPEN6_QUEUE=65513
FAILOPEN6_PORT=4462
NO_FAIL_OPEN6_PORT=4463
TCP_DELAY_QUEUE=65524
TCP_DELAY_MARK=21076
TCP_CONTROL_QUEUE=65522
TCP_CONTROL_MARK=21078
TCP_HOLD_QUEUE=65520
TCP_HOLD_MARK=21080
QUIC_MARK=21073
UDPLEN_MARK=21077
IPV6_QUIC_MARK=21079
VOICE_QUEUE=65519
VOICE_MARK=21081
OBSERVE_QUEUE=65518
R2OD_OVERFLOW_PID=
QUIC_SERVE_PID=
NS="r2o-nfq-test-$$"
PEER_NS="r2o-nfq-peer-$$"
R2O_VETH_CLIENT="r2c$$"
R2O_VETH_PEER="r2s$$"
WORK=$(mktemp -d)

cleanup() {
    test_exit_status=$?
    if [ -n "$QUIC_SERVE_PID" ]; then
        kill -TERM "$QUIC_SERVE_PID" 2>/dev/null || true
        wait "$QUIC_SERVE_PID" 2>/dev/null || true
        QUIC_SERVE_PID=
    fi
    if [ -n "$R2OD_OVERFLOW_PID" ]; then
        kill -CONT "$R2OD_OVERFLOW_PID" 2>/dev/null || true
        kill -TERM "$R2OD_OVERFLOW_PID" 2>/dev/null || true
        wait "$R2OD_OVERFLOW_PID" 2>/dev/null || true
        R2OD_OVERFLOW_PID=
    fi
    if ip netns list | awk '{print $1}' | grep -Fxq "$NS"; then
        ip netns pids "$NS" | xargs -r kill 2>/dev/null || true
        ip netns del "$NS" 2>/dev/null || true
    fi
    if ip netns list | awk '{print $1}' | grep -Fxq "$PEER_NS"; then
        ip netns pids "$PEER_NS" | xargs -r kill 2>/dev/null || true
        ip netns del "$PEER_NS" 2>/dev/null || true
    fi
    if [ "$test_exit_status" -ne 0 ] && [ -f "$WORK/r2o-datapath-voice.log" ]; then
        echo "журнал datapath voice перед отказом namespace-проверки:" >&2
        tail -n 80 "$WORK/r2o-datapath-voice.log" >&2 || true
    fi
    if [ "${KEEP_TEST_WORK:-0}" = "1" ]; then
        echo "сохранены файлы проверки: $WORK" >&2
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT HUP INT TERM

if [ "$(id -u)" -ne 0 ]; then
    echo "запустите от root, например: sudo sh scripts/test-nfq-netns.sh" >&2
    exit 1
fi
for tool in ip nft python3; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "не найдена обязательная команда: $tool" >&2
        exit 1
    }
done
if [ "$BUILD_DEFAULT_BINARIES" -eq 1 ] || \
    [ ! -x "$R2OD_BIN" ] || [ ! -x "$R2OC_BIN" ]; then
    cargo build --release --locked --package r2o-datapath --package r2o-controller
fi
r2o_version=$("$R2OD_BIN" --version)
R2O_CONTROL_WIRE=${r2o_version##*wire=}
case $R2O_CONTROL_WIRE in
    ''|*[!0-9]*)
        echo "не удалось прочитать версию control wire из r2o-datapath --version" >&2
        exit 1
        ;;
esac
R2OD_BIN="$R2OD_BIN" R2OC_BIN="$R2OC_BIN" sh "$SCRIPT_DIR/r2o-quic-silence-netns.sh"

printf '\122\062\117\120\000\001\000\012\000\000\000\002\000\002\000\002\021\002\001\017\000\001\001' >"$WORK/quicsplit.r2op"
printf '\122\062\117\120\000\001\000\013\000\000\000\002\000\002\000\002\021\002\001\020\000\001\001' >"$WORK/quicdeny.r2op"
python3 - "$WORK/quic-ipfrag.r2op" <<'PY'
import struct
import sys

def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value

records = [tlv(0x0002, b"\x11\x02"), tlv(0x010c, b"\x01")]
header = b"R2OP" + struct.pack("!HHHH", 1, 7, 0, len(records))
with open(sys.argv[1], "wb") as output:
    output.write(header + b"".join(records))
PY
printf '\122\062\117\120\000\001\000\011\000\000\000\002\000\002\000\002\021\002\001\016\000\002\000\007' >"$WORK/udplen.r2op"
python3 - "$WORK/tcp-split.r2op" <<'PY'
import struct
import sys

def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value

# minexec=11 и input tls-sni: план обязан удерживать неполный ClientHello
# до появления SNI, затем разрезать его на границе имени.
records = [
    tlv(0x0002, b"\x06\x01"),
    tlv(0x010a, b""),
    tlv(0x0100, b"\x00\x05\x00\x00"),
]
header = b"R2OP" + struct.pack("!HHHH", 1, 11, 0, len(records))
with open(sys.argv[1], "wb") as output:
    output.write(header + b"".join(records))
PY
python3 - "$WORK/tcp-hold.r2op" <<'PY'
import struct
import sys

def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value

records = [
    tlv(0x0002, b"\x06\x01"),
    tlv(0x0100, b"\x00\x05\x00\x00"),
    tlv(0x0109, b"\x01"),
    tlv(0x010a, b""),
]
header = b"R2OP" + struct.pack("!HHHH", 1, 5, 0, len(records))
with open(sys.argv[1], "wb") as output:
    output.write(header + b"".join(records))
PY
python3 - "$WORK/tcp-empty.r2op" <<'PY'
import struct
import sys

record = struct.pack("!HHBB", 0x0002, 2, 6, 1)
header = b"R2OP" + struct.pack("!HHHH", 1, 0, 0, 1)
with open(sys.argv[1], "wb") as output:
    output.write(header + record)
PY
python3 - "$WORK/tcp-delay.r2op" <<'PY'
import struct
import sys

def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value

records = [
    tlv(0x0002, b"\x06\x01"),
    tlv(0x0010, b"\x00\x01FAKE"),
    tlv(0x0011, b"\x00\x01\x00\x01\x00\x00\x00\x00"),
    tlv(0x0101, b"\x00\x01\x00\x01\x02\x00" + (100_000).to_bytes(4, "big")),
]
header = b"R2OP" + struct.pack("!HHHH", 1, 0, 0, len(records))
with open(sys.argv[1], "wb") as output:
    output.write(header + b"".join(records))
PY
python3 - "$WORK/voice.r2op" <<'PY'
import struct
import sys

def tlv(kind, value):
    return struct.pack("!HH", kind, len(value)) + value

records = [
    tlv(0x0002, b"\x11\x03"),
    tlv(0x0010, b"\x00\x01FAKE"),
    tlv(0x0011, b"\x00\x01\x02\x00\x00\x00\x00\x00"),
    tlv(0x0101, b"\x00\x01\x00\x01\x01\x00\x00\x00\x00\x00"),
]
header = b"R2OP" + struct.pack("!HHHH", 1, 1, 0, len(records))
with open(sys.argv[1], "wb") as output:
    output.write(header + b"".join(records))
PY
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route add default dev lo
ip netns exec "$NS" ip -6 route add default dev lo
ip netns exec "$NS" nft add table inet r2o
ip netns exec "$NS" nft 'add chain inet r2o output { type filter hook output priority 0; policy accept; }'
ip netns exec "$NS" nft 'add chain inet r2o input { type filter hook input priority 0; policy accept; }'
ip netns exec "$NS" nft add rule inet r2o output udp dport 443 queue num "$QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output udp dport 4444 queue num 65528 bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 udp dport "$FAILOPEN_PORT" meta mark != 119 counter queue num "$FAILOPEN_QUEUE"
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 udp dport "$NO_FAIL_OPEN_PORT" meta mark != 119 counter queue num "$NO_FAIL_OPEN_QUEUE"
ip netns exec "$NS" nft add rule inet r2o output ip6 daddr ::1 udp dport "$FAILOPEN6_PORT" meta mark != 119 counter queue num "$FAILOPEN6_QUEUE"
ip netns exec "$NS" nft add rule inet r2o output ip6 daddr ::1 udp dport "$NO_FAIL_OPEN6_PORT" meta mark != 119 counter queue num "$NO_FAIL_OPEN6_QUEUE"
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 udp dport 50004 meta mark != "$VOICE_MARK" queue num "$VOICE_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 udp sport 50004 queue num "$VOICE_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 4445 meta mark != "$TCP_MARK" queue num "$TCP_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 4445 queue num "$TCP_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 4447 meta mark != "$TCP_DELAY_MARK" queue num "$TCP_DELAY_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 4447 queue num "$TCP_DELAY_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 4449 meta mark != "$TCP_CONTROL_MARK" queue num "$TCP_CONTROL_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 4449 queue num "$TCP_CONTROL_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp sport 40131 tcp dport 80 queue num "$OBSERVE_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 80 queue num "$TCP_CONTROL_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 80 tcp dport 40129 queue num "$TCP_CONTROL_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 80 queue num "$OBSERVE_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 4450 meta mark != "$TCP_HOLD_MARK" queue num "$TCP_HOLD_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip saddr 127.0.0.1 tcp sport 4450 queue num "$TCP_HOLD_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip6 daddr ::1 tcp dport 4446 meta mark != "$TCP6_MARK" queue num "$TCP6_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o input ip6 saddr ::1 tcp sport 4446 queue num "$TCP6_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 udp dport 4451 queue num "$OBSERVE_QUEUE" bypass
ip netns exec "$NS" nft add rule inet r2o output ip daddr 127.0.0.1 tcp dport 4452 queue num "$OBSERVE_QUEUE" bypass
ip netns exec "$NS" nft add chain inet r2o quic_observe '{ type filter hook output priority 1; policy accept; }'
ip netns exec "$NS" nft add rule inet r2o quic_observe ip daddr 127.0.0.1 udp dport 443 queue num "$OBSERVE_QUEUE" bypass
ip netns exec "$NS" nft add chain inet r2o quic_control '{ type filter hook output priority 2; policy accept; }'
ip netns exec "$NS" nft add rule inet r2o quic_control ip daddr 127.0.0.1 udp dport 443 queue num "$TCP_CONTROL_QUEUE" bypass

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$QUEUE" --family ipv4 --plan "$WORK/quicsplit.r2op" \
    --mark "$QUIC_MARK" --control "$WORK/r2o-datapath-quic.sock" \
    >"$WORK/r2o-datapath.log" 2>&1 &
R2OD_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath.log" >&2
    exit 1
fi

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue 65528 --family ipv4 --plan "$WORK/udplen.r2op" \
    --mark "$UDPLEN_MARK" \
    >"$WORK/r2o-datapath-udplen.log" 2>&1 &
R2OD_UDPLEN_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_UDPLEN_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-udplen.log" >&2
    exit 1
fi

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP_QUEUE" --family ipv4 --plan "$WORK/tcp-split.r2op" --mark "$TCP_MARK" \
    --control "$WORK/r2o-datapath-tcp.sock" \
    >"$WORK/r2o-datapath-tcp.log" 2>&1 &
R2OD_TCP_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_TCP_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-tcp.log" >&2
    exit 1
fi

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP6_QUEUE" --family ipv6 --plan "$WORK/tcp-split.r2op" --mark "$TCP6_MARK" \
    --control "$WORK/r2o-datapath-tcp6.sock" \
    >"$WORK/r2o-datapath-tcp6.log" 2>&1 &
R2OD_TCP6_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_TCP6_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-tcp6.log" >&2
    exit 1
fi

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP_DELAY_QUEUE" --family ipv4 --plan "$WORK/tcp-delay.r2op" --mark "$TCP_DELAY_MARK" \
    >"$WORK/r2o-datapath-tcp-delay.log" 2>&1 &
R2OD_TCP_DELAY_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_TCP_DELAY_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-tcp-delay.log" >&2
    exit 1
fi

ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP_CONTROL_QUEUE" --family ipv4 --controller-only \
    --mark "$TCP_CONTROL_MARK" --control "$WORK/r2o-datapath-control.sock" \
    >"$WORK/r2o-datapath-control.log" 2>&1 &
R2OD_CONTROL_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_CONTROL_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-control.log" >&2
    exit 1
fi
ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$VOICE_QUEUE" --family ipv4 --controller-only \
    --mark "$VOICE_MARK" --control "$WORK/r2o-datapath-voice.sock" \
    --r2o-udp-reverse-visible \
    >"$WORK/r2o-datapath-voice.log" 2>&1 &
R2OD_VOICE_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_VOICE_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-voice.log" >&2
    exit 1
fi
ip netns exec "$NS" "$R2OD_BIN" \
    --queue "$OBSERVE_QUEUE" --family ipv4 --control "$WORK/r2o-datapath-observe.sock" \
    >"$WORK/r2o-datapath-observe.log" 2>&1 &
R2OD_OBSERVE_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_OBSERVE_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-observe.log" >&2
    exit 1
fi
printf '%s\n' '{"boxes":[]}' >"$WORK/observe-catalog.json"
ip netns exec "$NS" "$R2OC_BIN" --serve "$WORK/r2o-datapath-observe.sock" "$WORK/observe-catalog.json" \
    >"$WORK/r2o-controller-observe.log" 2>&1 &
R2OC_OBSERVE_PID=$!
observe_attempt=0
while ! grep -Fq "наблюдение активно" "$WORK/r2o-controller-observe.log"; do
    if ! kill -0 "$R2OC_OBSERVE_PID" 2>/dev/null || [ "$observe_attempt" -ge 20 ]; then
        cat "$WORK/r2o-controller-observe.log" >&2
        exit 1
    fi
    sleep 0.05
    observe_attempt=$((observe_attempt + 1))
done
ip netns exec "$NS" "$R2OC_BIN" --set-name "$WORK/r2o-datapath-voice.sock" \
    @discord-voice ipv4 voice "$WORK/voice.r2op"
ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP_HOLD_QUEUE" --family ipv4 --plan "$WORK/tcp-hold.r2op" --mark "$TCP_HOLD_MARK" \
    >"$WORK/r2o-datapath-hold.log" 2>&1 &
R2OD_HOLD_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_HOLD_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-hold.log" >&2
    exit 1
fi
python3 - "$WORK/catalog.json" <<'PY'
import json
import sys

plan = (
    "r2o-plan 1 11\n"
    "id 00000000000000000000000000000000\n"
    "proto tcp tls\n"
    "input tls-sni\n"
    "split sni_middle 0\n"
)
delay_plan = (
    "r2o-plan 1 11\n"
    "id 22222222222222222222222222222222\n"
    "proto tcp tls\n"
    "input tls-sni\n"
    "payload 1 46414b45\n"
    "poison 1 badsum\n"
    "fake payload=1 poison=1 repeats=2 gap_us=100000 place=before\n"
)
http_plan = (
    "r2o-plan 1 11\n"
    "id 11111111111111111111111111111111\n"
    "proto tcp http\n"
    "split sni_middle 0\n"
)
now = "2026-10-18T00:00:00Z"
catalog = {
    "schema": 1,
    "updated": now,
    "boxes": [{
        "id": "netns-control",
        "created": now,
        "updated": now,
        "plans": [
            {
                "id": "netns-split",
                "proto": "tls",
                "text": plan,
                "added": now,
                "successes": 1,
                "enabled": True,
            },
            {
                "id": "netns-delay",
                "proto": "tls",
                "text": delay_plan,
                "added": now,
                "successes": 1,
                "enabled": True,
            },
            {
                "id": "netns-http",
                "proto": "http",
                "text": http_plan,
                "added": now,
                "successes": 1,
                "enabled": True,
            },
        ],
        "bindings": [
            {
                "kind": "name",
                "target": "example.test",
                "plan_id": "netns-split",
                "level": 3,
                "confirmed": now,
                "successes": 1,
                "enabled": True,
                "transport": 6,
                "family": 4,
                "shape": 1,
            },
            {
                "kind": "name",
                "target": "delay.example.test",
                "plan_id": "netns-delay",
                "level": 3,
                "confirmed": now,
                "successes": 1,
                "enabled": True,
                "transport": 6,
                "family": 4,
                "shape": 1,
            },
            {
                "kind": "name",
                "target": "example.test",
                "plan_id": "netns-http",
                "level": 3,
                "confirmed": now,
                "successes": 1,
                "enabled": True,
                "transport": 6,
                "family": 4,
                "shape": 7,
            },
            {
                "kind": "name",
                "target": "example.test",
                "plan_id": "netns-split",
                "level": 3,
                "confirmed": now,
                "successes": 1,
                "enabled": True,
                "transport": 6,
                "family": 6,
                "shape": 1,
            },
        ],
    }],
}
with open(sys.argv[1], "w", encoding="utf-8") as output:
    json.dump(catalog, output)
PY
ip netns exec "$NS" "$R2OC_BIN" --apply-catalog \
    "$WORK/r2o-datapath-control.sock" "$WORK/catalog.json"
ip netns exec "$NS" "$R2OC_BIN" --apply-catalog \
    "$WORK/r2o-datapath-tcp.sock" "$WORK/catalog.json"
ip netns exec "$NS" "$R2OC_BIN" --apply-catalog \
    "$WORK/r2o-datapath-tcp6.sock" "$WORK/catalog.json"
catalog_sha_before_restart=$(sha256sum "$WORK/catalog.json" | cut -d' ' -f1)
kill -TERM "$R2OD_CONTROL_PID"
wait "$R2OD_CONTROL_PID" 2>/dev/null || true
ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$TCP_CONTROL_QUEUE" --family ipv4 --controller-only \
    --mark "$TCP_CONTROL_MARK" --control "$WORK/r2o-datapath-control.sock" \
    >"$WORK/r2o-datapath-control-restarted.log" 2>&1 &
R2OD_CONTROL_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_CONTROL_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-control-restarted.log" >&2
    exit 1
fi
ip netns exec "$NS" "$R2OC_BIN" --apply-catalog \
    "$WORK/r2o-datapath-control.sock" "$WORK/catalog.json"
[ "$(sha256sum "$WORK/catalog.json" | cut -d' ' -f1)" = "$catalog_sha_before_restart" ]
echo "ПРОЙДЕНО: после перезапуска datapath план повторно загружен из неизменённого каталога"

ip netns exec "$NS" python3 - "$FIXTURE" <<'PY'
import socket
import sys
import threading

with open(sys.argv[1], "rb") as fixture:
    initial = fixture.read()
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 4444))
server.settimeout(4)
received = {}

def receive():
    received["payload"], _ = server.recvfrom(4096)

thread = threading.Thread(target=receive)
thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.sendto(initial, ("127.0.0.1", 4444))
thread.join(5)
if thread.is_alive():
    raise SystemExit("ОШИБКА: UDP-датаграмма с удлинённой нагрузкой не дошла до сервера")
expected = initial + b"\x00" * 7
if received["payload"] != expected:
    raise SystemExit(f"ОШИБКА: неожиданные данные UDP после удлинения: {received['payload']!r}")
print("ПРОЙДЕНО: удлинение IPv4 UDP выполнено через NFQUEUE с корректными длиной и контрольными суммами")
PY

ip netns exec "$NS" python3 - "$FIXTURE" "$EXPECTED_SHA256" <<'PY'
import hashlib
import socket
import sys
import threading

fixture, expected = sys.argv[1:]
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 443))
server.settimeout(4)
result = {}

def receive():
    payload, _ = server.recvfrom(4096)
    result["sha256"] = hashlib.sha256(payload).hexdigest()

thread = threading.Thread(target=receive)
thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
with open(fixture, "rb") as source:
    client.sendto(source.read(), ("127.0.0.1", 443))
thread.join(5)
if thread.is_alive():
    raise SystemExit("ОШИБКА: UDP-пакет не дошёл до сервера")
print("SHA-256 принятого пакета:", result["sha256"])
if result["sha256"] != expected:
    raise SystemExit("ОШИБКА: NFQUEUE не передал ожидаемую после разделения QUIC-нагрузку")
print("ПРОЙДЕНО: r2o-datapath преобразовал IPv4 QUIC Initial и передал его через NFQUEUE")
PY

quic_event_attempt=0
while ! grep -Fq 'наблюдение QUIC: IPv4, форма=QUIC, SNI="example.com"' "$WORK/r2o-controller-observe.log"; do
    if ! kill -0 "$R2OC_OBSERVE_PID" 2>/dev/null || [ "$quic_event_attempt" -ge 20 ]; then
        cat "$WORK/r2o-controller-observe.log" >&2
        exit 1
    fi
    sleep 0.05
    quic_event_attempt=$((quic_event_attempt + 1))
done
echo "ПРОЙДЕНО: r2o-controller --serve принял проверенное событие QUIC HELLO из NFQUEUE"

python3 - "$WORK/quic-catalog.json" <<'PY'
import json
import sys

now = "2026-10-18T00:00:00Z"
plan = (
    "r2o-plan 1 11\n"
    "id 33333333333333333333333333333333\n"
    "proto udp quic\n"
    "quicdeny 1\n"
    "order forward\n"
)
catalog = {
    "schema": 1,
    "updated": now,
    "boxes": [{
        "id": "netns-quic",
        "created": now,
        "updated": now,
        "plans": [{
            "id": "netns-quic-deny",
            "proto": "quic",
            "text": plan,
            "added": now,
            "successes": 1,
            "enabled": True,
        }],
        "bindings": [{
            "kind": "name",
            "target": "example.com",
            "plan_id": "netns-quic-deny",
            "level": 3,
            "confirmed": now,
            "successes": 1,
            "enabled": True,
            "transport": 17,
            "family": 4,
            "shape": 3,
        }],
    }],
}
with open(sys.argv[1], "w", encoding="utf-8") as output:
    json.dump(catalog, output)
PY
ip netns exec "$NS" "$R2OC_BIN" --serve "$WORK/r2o-datapath-quic.sock" \
    "$WORK/quic-catalog.json" >"$WORK/r2o-controller-quic.log" 2>&1 &
QUIC_SERVE_PID=$!
quic_plan_attempt=0
while ! grep -Eq 'каталог (загружен|обработан|синхронизирован)' "$WORK/r2o-controller-quic.log"; do
    if ! kill -0 "$QUIC_SERVE_PID" 2>/dev/null || [ "$quic_plan_attempt" -ge 40 ]; then
        cat "$WORK/r2o-controller-quic.log" >&2
        exit 1
    fi
    sleep 0.05
    quic_plan_attempt=$((quic_plan_attempt + 1))
done
ip netns exec "$NS" python3 - "$FIXTURE" <<'PY'
import socket
import sys

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 443))
server.settimeout(0.5)
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
with open(sys.argv[1], "rb") as source:
    client.sendto(source.read(), ("127.0.0.1", 443))
try:
    server.recvfrom(4096)
except socket.timeout:
    print("ПРОЙДЕНО: план QUIC с SNI, установленный контроллером, отбросил проверенный Initial")
else:
    raise SystemExit("ОШИБКА: план QUIC с SNI, установленный контроллером, не отбросил Initial")
PY
if [ -n "$QUIC_SERVE_PID" ]; then
    kill -TERM "$QUIC_SERVE_PID" 2>/dev/null || true
    wait "$QUIC_SERVE_PID" 2>/dev/null || true
    QUIC_SERVE_PID=
fi

ip netns exec "$NS" python3 - <<'PY'
import socket

payload = b"observe mode passes this datagram unchanged"
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 4451))
server.settimeout(1)
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.sendto(payload, ("127.0.0.1", 4451))
received, _ = server.recvfrom(4096)
if received != payload:
    raise SystemExit("ОШИБКА: режим наблюдения изменил UDP-датаграмму из очереди")
print("ПРОЙДЕНО: режим наблюдения запустился без плана и пропустил трафик NFQUEUE без изменений")
PY

ip netns exec "$NS" python3 - <<'PY'
import socket
import threading

def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise RuntimeError("TCP stream closed before ClientHello was complete")
        data.extend(part)
    return bytes(data)

host = b"passive.example.test"
sni = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
extension = b"\x00\x00" + len(sni).to_bytes(2, "big") + sni
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extension).to_bytes(2, "big") + extension)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4452))
server.listen(1)
server.settimeout(3)
received = {}

def receive_hello():
    connection, _ = server.accept()
    with connection:
        connection.settimeout(3)
        received["hello"] = read_exact(connection, len(hello))

thread = threading.Thread(target=receive_hello)
thread.start()
client = socket.create_connection(("127.0.0.1", 4452), timeout=3)
client.sendall(hello)
client.close()
thread.join(3)
server.close()
if thread.is_alive() or received.get("hello") != hello:
    raise SystemExit("ОШИБКА: режим наблюдения задержал, изменил или потерял поток ClientHello")
print("ПРОЙДЕНО: режим наблюдения пропустил исходный поток ClientHello без изменений")
PY

observe_attempt=0
while ! grep -Fq 'SNI="passive.example.test"' "$WORK/r2o-controller-observe.log"; do
    if ! kill -0 "$R2OC_OBSERVE_PID" 2>/dev/null || [ "$observe_attempt" -ge 20 ]; then
        cat "$WORK/r2o-controller-observe.log" >&2
        exit 1
    fi
    sleep 0.05
    observe_attempt=$((observe_attempt + 1))
done
echo "ПРОЙДЕНО: r2o-controller --serve принял событие TLS HELLO из NFQUEUE"

ip netns exec "$NS" python3 <<'PY'
import socket
import threading

request = b"GET /observed HTTP/1.1\r\nHost: passive.example.test\r\nConnection: close\r\n\r\n"
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 80))
server.listen(1)
server.settimeout(3)
received = {}

def receive_request():
    connection, _ = server.accept()
    with connection:
        connection.settimeout(3)
        received["request"] = connection.recv(4096)
        response = b"HTTP/1.1 302 Found\r\nLocation: http://lawfilter.example/blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        connection.sendall(response)

thread = threading.Thread(target=receive_request)
thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40131))
client.settimeout(3)
client.connect(("127.0.0.1", 80))
client.sendall(request)
response = client.recv(4096)
client.close()
thread.join(3)
server.close()
if thread.is_alive() or received.get("request") != request:
    raise SystemExit("ОШИБКА: пассивное наблюдение HTTP изменило или задержало запрос")
if response != b"HTTP/1.1 302 Found\r\nLocation: http://lawfilter.example/blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n":
    raise SystemExit("ОШИБКА: пассивное наблюдение HTTP изменило ответ сервера")
print("ПРОЙДЕНО: режим наблюдения пропустил HTTP-запрос без изменений")
PY

observe_attempt=0
while ! grep -Fq 'наблюдение HTTP: IPv4, форма=HTTP-запрос, Host="passive.example.test"' "$WORK/r2o-controller-observe.log"; do
    if ! kill -0 "$R2OC_OBSERVE_PID" 2>/dev/null || [ "$observe_attempt" -ge 20 ]; then
        cat "$WORK/r2o-controller-observe.log" >&2
        exit 1
    fi
    sleep 0.05
    observe_attempt=$((observe_attempt + 1))
done
echo "ПРОЙДЕНО: r2o-controller --serve принял событие полного HTTP-запроса из NFQUEUE"

observe_attempt=0
while ! grep -Fq 'наблюдение HTTP-ответа: IPv4, Host="passive.example.test", исход=обнаружен портал' "$WORK/r2o-controller-observe.log"; do
    if ! kill -0 "$R2OC_OBSERVE_PID" 2>/dev/null || [ "$observe_attempt" -ge 20 ]; then
        cat "$WORK/r2o-controller-observe.log" >&2
        exit 1
    fi
    sleep 0.05
    observe_attempt=$((observe_attempt + 1))
done
echo "ПРОЙДЕНО: r2o-controller --serve распознал портальный исход HTTP-ответа из NFQUEUE"

ip netns exec "$NS" python3 - "$TCP_MARK" <<'PY'
import socket
import struct
import sys
import threading

mark = int(sys.argv[1])
host = b"example.test"
sni_data = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
sni_extension = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
padding = b"\x00\x15" + (400).to_bytes(2, "big") + bytes([0x5A]) * 400
extensions = sni_extension + padding
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extensions).to_bytes(2, "big") + extensions)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
first_segment_len = 73
split_offset = 61 + len(host) // 2
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4445))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["hello"] = bytes(data)
    connection.close()

capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("127.0.0.1", 0))
capture.settimeout(0.1)
captured = []
stop = threading.Event()

def capture_packets():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 40 or packet[0] >> 4 != 4:
            continue
        ip_header = (packet[0] & 0x0f) * 4
        if packet[9] != socket.IPPROTO_TCP or len(packet) < ip_header + 20:
            continue
        tcp = packet[ip_header:]
        source, destination = struct.unpack("!HH", tcp[:4])
        if destination != 4445:
            continue
        tcp_header = (tcp[12] >> 4) * 4
        sequence = struct.unpack("!I", tcp[4:8])[0]
        captured.append((source, sequence, len(tcp) - tcp_header))

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_packets)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40123))
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 4445))
client.sendall(hello[:first_segment_len])
threading.Event().wait(0.05)
client.sendall(hello[first_segment_len:])
server_thread.join(4)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive():
    raise SystemExit("ОШИБКА: TCP ClientHello не дошёл до сервера")
if received.get("hello") != hello:
    raise SystemExit(f"ОШИБКА: TCP-поток после разделения отличается: {received.get('hello')!r}")
payloads = [(seq, size) for source, seq, size in captured if source == 40123]
if not any(size == split_offset and (seq + split_offset, first_segment_len - split_offset) in payloads
           for seq, size in payloads):
    raise SystemExit(f"ОШИБКА: NFQUEUE не разделил неполный ClientHello на границе SNI: {payloads!r}")
print("ПРОЙДЕНО: разделённый на SNI ClientHello и последующие TCP-данные дошли до сервера без изменений")
PY

ip netns exec "$NS" python3 - <<'PY'
import socket
import struct
import threading

host = b"example.test"
sni_data = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
sni_extension = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
padding = b"\x00\x15" + (400).to_bytes(2, "big") + bytes([0x5A]) * 400
extensions = sni_extension + padding
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extensions).to_bytes(2, "big") + extensions)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
first_segment_len = 73
split_offset = 61 + len(host) // 2

server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("::1", 4446))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["hello"] = bytes(data)
    connection.close()

capture = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("::1", 0))
capture.settimeout(0.1)
captured = []
stop = threading.Event()

def capture_packets():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 20:
            continue
        source, destination = struct.unpack("!HH", packet[:4])
        if destination != 4446:
            continue
        tcp_header = (packet[12] >> 4) * 4
        sequence = struct.unpack("!I", packet[4:8])[0]
        captured.append((source, sequence, len(packet) - tcp_header))

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_packets)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
client.bind(("::1", 40124))
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("::1", 4446))
client.sendall(hello[:first_segment_len])
threading.Event().wait(0.05)
client.sendall(hello[first_segment_len:])
server_thread.join(4)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive():
    raise SystemExit("ОШИБКА: IPv6 TCP ClientHello не дошёл до сервера")
if received.get("hello") != hello:
    raise SystemExit(f"ОШИБКА: IPv6-поток после разделения отличается: {received.get('hello')!r}")
payloads = [(seq, size) for source, seq, size in captured if source == 40124]
if not any(size == split_offset and (seq + split_offset, first_segment_len - split_offset) in payloads
           for seq, size in payloads):
    raise SystemExit(f"ОШИБКА: IPv6 NFQUEUE не разделил поток на границе SNI: {payloads!r}")
print("ПРОЙДЕНО: IPv6 ClientHello разделён на границе SNI и дошёл до сервера без изменений")
PY

ip netns exec "$NS" python3 <<'PY'
import socket
import struct
import threading
import time

body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00\x00\x00"
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4447))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["hello"] = bytes(data)
    threading.Event().wait(0.25)
    connection.close()

capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("127.0.0.1", 0))
capture.settimeout(0.1)
fake_times = []
stop = threading.Event()

def capture_fakes():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 40 or packet[0] >> 4 != 4:
            continue
        ip_header = (packet[0] & 0x0f) * 4
        if packet[9] != socket.IPPROTO_TCP or len(packet) < ip_header + 20:
            continue
        tcp = packet[ip_header:]
        source, destination = struct.unpack("!HH", tcp[:4])
        tcp_header = (tcp[12] >> 4) * 4
        if source == 40125 and destination == 4447 and tcp[tcp_header:] == b"FAKE":
            fake_times.append(time.monotonic())

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_fakes)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40125))
client.connect(("127.0.0.1", 4447))
client.sendall(hello)
server_thread.join(3)
time.sleep(0.35)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive() or received.get("hello") != hello:
    raise SystemExit("ОШИБКА: план отложенных подделок изменил или заблокировал исходный TLS-поток")
if len(fake_times) < 2:
    raise SystemExit(f"ОШИБКА: планировщик не отправил оба поддельных пакета: {fake_times!r}")
gap = fake_times[1] - fake_times[0]
if not 0.08 <= gap <= 0.5:
    raise SystemExit(f"ОШИБКА: интервал планировщика вместо 100 мс составил {gap:.3f} с")
print(f"ПРОЙДЕНО: NFQUEUE отправил отложенный TCP-пакет по расписанию с интервалом {gap:.3f} с")
PY

ip netns exec "$NS" python3 <<'PY'
import socket
import struct
import threading
import time

host = b"delay.example.test"
sni_data = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
sni = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
versions = b"\x00\x2b\x00\x03\x02\x03\x04"
extensions = sni + versions
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extensions).to_bytes(2, "big") + extensions)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4449))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["hello"] = bytes(data)
    time.sleep(0.25)
    connection.close()

capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("127.0.0.1", 0))
capture.settimeout(0.1)
fake_times = []
stop = threading.Event()

def capture_fakes():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 40 or packet[0] >> 4 != 4:
            continue
        ip_header = (packet[0] & 0x0f) * 4
        if packet[9] != socket.IPPROTO_TCP or len(packet) < ip_header + 20:
            continue
        tcp = packet[ip_header:]
        source, destination = struct.unpack("!HH", tcp[:4])
        tcp_header = (tcp[12] >> 4) * 4
        if source == 40127 and destination == 4449 and tcp[tcp_header:] == b"FAKE":
            fake_times.append(time.monotonic())

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_fakes)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40127))
client.connect(("127.0.0.1", 4449))
client.sendall(hello)
server_thread.join(3)
time.sleep(0.35)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive() or received.get("hello") != hello:
    actual = received.get("hello", b"")
    raise SystemExit(
        "ОШИБКА: план, установленный контроллером, изменил или заблокировал TLS-поток: "
        f"expected {len(hello)} bytes, received {len(actual)}, fake packets {len(fake_times)}"
    )
if len(fake_times) < 2:
    raise SystemExit(f"ОШИБКА: план, установленный контроллером, не отправил отложенные подделки: {fake_times!r}")
gap = fake_times[1] - fake_times[0]
if not 0.08 <= gap <= 0.5:
    raise SystemExit(f"ОШИБКА: интервал плана, установленного контроллером, составил {gap:.3f} с")
print(f"ПРОЙДЕНО: контроллер установил SNI-план, а datapath применил его с интервалом {gap:.3f} с")
PY

ip netns exec "$NS" python3 <<'PY'
import socket

request = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(range(12))
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 50004))
server.settimeout(2)
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.bind(("127.0.0.1", 40150))
client.sendto(request, ("127.0.0.1", 50004))
received = [server.recvfrom(2048)[0], server.recvfrom(2048)[0]]
client.close()
server.close()
if received != [b"FAKE", request]:
    raise SystemExit(f"ОШИБКА: неверный порядок UDP-подделки Discord RTC и исходного пакета: {received!r}")
print("ПРОЙДЕНО: контроллер установил @discord-voice, datapath отправил подделку перед исходным STUN-запросом")
PY

ip netns exec "$NS" python3 - "$WORK/r2o-datapath-voice.sock" "$R2O_CONTROL_WIRE" "$WORK/voice.r2op" <<'PY'
import socket
import struct
import sys
import threading
import time

def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise RuntimeError("контрольный сокет закрыл соединение")
        data.extend(chunk)
    return bytes(data)

def read_frame(stream):
    length = struct.unpack("!I", read_exact(stream, 4))[0]
    payload = read_exact(stream, length)
    return struct.unpack("!H", payload[:2])[0], payload[2:]

controller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
controller.settimeout(6)
controller.connect(sys.argv[1])
kind, greeting = read_frame(controller)
wire_version = int(sys.argv[2])
if kind != 0x000A or len(greeting) < 40 or struct.unpack("!H", greeting[38:40])[0] != wire_version:
    raise SystemExit(
        "ОШИБКА: datapath отправил неверное приветствие control wire: "
        f"kind=0x{kind:04x}, body={greeting.hex()}, ожидалась версия {wire_version}"
    )

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 50004))
server.settimeout(3)
received = []

def receive_datagrams():
    for _ in range(3):
        received.append(server.recvfrom(2048))

receiver = threading.Thread(target=receive_datagrams)
receiver.start()
request = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(range(12))
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.bind(("127.0.0.1", 40151))
client.sendto(request, ("127.0.0.1", 50004))
time.sleep(0.1)
client.sendto(request, ("127.0.0.1", 50004))
receiver.join(3)
if receiver.is_alive() or [payload for payload, _ in received] != [b"FAKE", request, request]:
    raise SystemExit(f"ОШИБКА: voice-план повторно применён к одному UDP-потоку или изменил пакет: {received!r}")

deadline = time.monotonic() + 5
while time.monotonic() < deadline:
    kind, event = read_frame(controller)
    if kind != 0x000D:
        continue
    if len(event) != 39 or event[0] != 4 or event[37] != 17 or event[38] != 1:
        raise SystemExit(f"ОШИБКА: неверный ключ или направление voice-события: {event!r}")
    first_suspect = event
    print(f"ПРОЙДЕНО: NFQUEUE передала голосовое подозрение контроллеру по wire {wire_version}")
    break
else:
    raise SystemExit("ОШИБКА: datapath не передал событие голосового подозрения")

controller.close()
time.sleep(0.2)
controller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
controller.settimeout(6)
controller.connect(sys.argv[1])
kind, greeting = read_frame(controller)
if kind != 0x000A or len(greeting) < 40 or struct.unpack("!H", greeting[38:40])[0] != wire_version:
    raise SystemExit(f"ОШИБКА: control reconnect отправил неверное приветствие: {kind:#x}, {greeting!r}")
deadline = time.monotonic() + 5
while time.monotonic() < deadline:
    kind, event = read_frame(controller)
    if kind != 0x000D:
        continue
    if event != first_suspect:
        raise SystemExit(f"ОШИБКА: reconnect изменил поток голосового подозрения: {event!r}")
    print("ПРОЙДЕНО: после control reconnect datapath повторно сообщил неразрешённый voice-поток")
    break
else:
    raise SystemExit("ОШИБКА: после control reconnect datapath не повторил voice-подозрение")

def send_command(command, body):
    payload = struct.pack("!H", command) + body
    controller.sendall(struct.pack("!I", len(payload)) + payload)

def wait_ack(command, trial_id=None):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        kind, body = read_frame(controller)
        if kind != 0x0008:
            continue
        if len(body) < 42 or struct.unpack("!H", body[38:40])[0] != command or body[40] != 1:
            raise SystemExit(f"ОШИБКА: команда 0x{command:04x} не принята datapath: {body!r}")
        if trial_id is not None and (len(body) != 58 or body[42:58] != trial_id):
            raise SystemExit(f"ОШИБКА: ACK не подтвердил voice trial ID: {body!r}")
        return
    raise SystemExit(f"ОШИБКА: datapath не подтвердил команду 0x{command:04x}")

send_command(0x0085, b"")
wait_ack(0x0085)
trial_id = bytes([0x55]) * 16
with open(sys.argv[3], "rb") as plan_file:
    voice_plan = plan_file.read()
probe_body = (
    socket.inet_aton("127.0.0.1")
    + socket.inet_aton("127.0.0.1")
    + struct.pack("!HI", 50004, 120_000)
    + voice_plan
    + trial_id
)
send_command(0x0095, probe_body)
wait_ack(0x0095, trial_id)

trial_request = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(range(12, 24))
trial_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
trial_client.bind(("127.0.0.1", 40152))
trial_client.sendto(trial_request, ("127.0.0.1", 50004))
trial_datagrams = []
for _ in range(2):
    try:
        trial_datagrams.append(server.recvfrom(2048))
    except TimeoutError:
        break
if [payload for payload, _ in trial_datagrams] != [b"FAKE", trial_request]:
    raise SystemExit(f"ОШИБКА: временный voice-план не применился к точному потоку: {trial_datagrams!r}")
response = b"\x01\x01\x00\x00\x21\x12\xa4\x42" + trial_request[8:20]
server.sendto(response, trial_datagrams[1][1])
trial_client.settimeout(3)
if trial_client.recvfrom(2048)[0] != response:
    raise SystemExit("ОШИБКА: клиент не получил STUN Binding Response через NFQUEUE")

deadline = time.monotonic() + 5
while time.monotonic() < deadline:
    kind, event = read_frame(controller)
    if kind != 0x001D:
        continue
    if len(event) != 54 or event[0] != 4 or event[37] != 17 or event[38:54] == bytes(16):
        raise SystemExit(f"ОШИБКА: неверное STUN-подтверждение voice-пробы: {event!r}")
    if event[38:54] != trial_id:
        raise SystemExit(f"ОШИБКА: STUN-подтверждение относится к другому trial: {event[38:54]!r}")
    print("ПРОЙДЕНО: NFQUEUE передала STUN Binding proof временной voice-пробы")
    break
else:
    raise SystemExit("ОШИБКА: datapath не подтвердил STUN Binding response")

def rtp(sequence, ssrc):
    return b"\x80\x60" + sequence.to_bytes(2, "big") + (sequence * 960).to_bytes(4, "big") + ssrc.to_bytes(4, "big") + b"\x00"

for sequence in range(100, 103):
    trial_client.sendto(rtp(sequence, 0x11223344), ("127.0.0.1", 50004))
    payload, client_address = server.recvfrom(2048)
    if payload != rtp(sequence, 0x11223344):
        raise SystemExit(f"ОШИБКА: исходный RTP пакет изменён: {payload!r}")
    server.sendto(rtp(sequence + 100, 0x55667788), client_address)
    if trial_client.recvfrom(2048)[0] != rtp(sequence + 100, 0x55667788):
        raise SystemExit("ОШИБКА: входящий RTP пакет не прошёл NFQUEUE без изменений")

deadline = time.monotonic() + 5
while time.monotonic() < deadline:
    kind, event = read_frame(controller)
    if kind != 0x001E:
        continue
    if (
        len(event) != 56
        or event[0] != 4
        or event[37] != 17
        or event[38:54] != trial_id
        or event[54:56] != b"\x03\x03"
    ):
        raise SystemExit(f"ОШИБКА: неверное подтверждение двустороннего RTP: {event!r}")
    print("ПРОЙДЕНО: NFQUEUE подтвердила три исходящих и три входящих RTP-пакета")
    break
else:
    raise SystemExit("ОШИБКА: NFQUEUE не передала подтверждение двустороннего RTP")

client.close()
trial_client.close()
server.close()
controller.close()
PY

ip netns exec "$NS" python3 <<'PY'
import socket
import struct
import threading
import time

host = b"example.test"
request = b"GET /held HTTP/1.1\r\nHost: " + host + b"\r\nConnection: close\r\n\r\n"
split_offset = request.index(host) + len(host) // 2
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 80))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(request):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["request"] = bytes(data)
    connection.close()

capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("127.0.0.1", 0))
capture.settimeout(0.1)
captured = []
stop = threading.Event()

def capture_packets():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 40 or packet[0] >> 4 != 4:
            continue
        ip_header = (packet[0] & 0x0f) * 4
        if packet[9] != socket.IPPROTO_TCP or len(packet) < ip_header + 20:
            continue
        tcp = packet[ip_header:]
        source, destination = struct.unpack("!HH", tcp[:4])
        tcp_header = (tcp[12] >> 4) * 4
        sequence = struct.unpack("!I", tcp[4:8])[0]
        if source == 40129 and destination == 80:
            captured.append((sequence, len(tcp) - tcp_header))

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_packets)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40129))
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 80))
client.sendall(request[:20])
threading.Event().wait(0.05)
client.sendall(request[20:])
server_thread.join(3)
time.sleep(0.1)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive() or received.get("request") != request:
    raise SystemExit("ОШИБКА: удержанный и разделённый HTTP-запрос не дошёл до сервера без изменений")
if not any(size == split_offset and
           (sequence + split_offset, len(request) - split_offset) in captured
           for sequence, size in captured):
    raise SystemExit(f"ОШИБКА: HTTP-план имени не применён к собранному запросу: {captured!r}")
print("ПРОЙДЕНО: NFQUEUE удержал разделённый HTTP Host, применил план и выпустил исходные пакеты")
PY

ip netns exec "$NS" python3 <<'PY'
import socket
import struct
import threading
import time

host = b"example.test"
sni_data = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
sni_extension = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
padding = b"\x00\x15" + (400).to_bytes(2, "big") + bytes(400)
extensions = sni_extension + padding
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extensions).to_bytes(2, "big") + extensions)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4450))
server.listen(1)
server.settimeout(3)
received = {}

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    data = bytearray()
    while len(data) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        data.extend(part)
    received["hello"] = bytes(data)
    connection.close()

capture = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
capture.bind(("127.0.0.1", 0))
capture.settimeout(0.1)
captured = []
stop = threading.Event()

def capture_packets():
    while not stop.is_set():
        try:
            packet, _ = capture.recvfrom(65535)
        except socket.timeout:
            continue
        if len(packet) < 40 or packet[0] >> 4 != 4:
            continue
        ip_header = (packet[0] & 0x0f) * 4
        if packet[9] != socket.IPPROTO_TCP or len(packet) < ip_header + 20:
            continue
        tcp = packet[ip_header:]
        source, destination = struct.unpack("!HH", tcp[:4])
        tcp_header = (tcp[12] >> 4) * 4
        sequence = struct.unpack("!I", tcp[4:8])[0]
        if source == 40128 and destination == 4450:
            captured.append((sequence, len(tcp) - tcp_header))

server_thread = threading.Thread(target=accept_and_read)
capture_thread = threading.Thread(target=capture_packets)
server_thread.start()
capture_thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40128))
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 4450))
client.sendall(hello[:73])
threading.Event().wait(0.05)
client.sendall(hello[73:])
server_thread.join(3)
time.sleep(0.1)
client.close()
stop.set()
capture_thread.join(1)
server.close()
capture.close()
if server_thread.is_alive() or received.get("hello") != hello:
    raise SystemExit("ОШИБКА: удержанный и разделённый ClientHello не дошёл до сервера без изменений")
split_offset = 61 + len(host) // 2
if not any(size == split_offset and
           (sequence + split_offset, len(hello) - split_offset) in captured
           for sequence, size in captured):
    with open("/proc/net/netfilter/nfnetlink_queue", encoding="ascii") as queues:
        queue_stats = queues.read().strip()
    raise SystemExit(
        "ОШИБКА: план TCP-потока не разделил собранный ClientHello: "
        f"пакеты={captured!r}, NFQUEUE={queue_stats!r}"
    )
print("ПРОЙДЕНО: NFQUEUE удержал разделённый ClientHello, применил TLS-план и выпустил исходные пакеты")
PY

ip netns exec "$NS" python3 - "$R2OD_HOLD_PID" <<'PY'
import os
import signal
import socket
import threading
import time
import sys

pid = int(sys.argv[1])
host = b"example.test"
sni_data = len(host + b"\x00\x00\x00").to_bytes(2, "big") + b"\x00" + len(host).to_bytes(2, "big") + host
sni_extension = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
padding = b"\x00\x15" + (400).to_bytes(2, "big") + bytes(400)
extensions = sni_extension + padding
body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" +
        len(extensions).to_bytes(2, "big") + extensions)
handshake = b"\x01" + len(body).to_bytes(3, "big") + body
hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 4450))
server.listen(1)
server.settimeout(3)
received = bytearray()
first_at = []

def accept_and_read():
    connection, _ = server.accept()
    connection.settimeout(3)
    while len(received) < len(hello):
        part = connection.recv(512)
        if not part:
            break
        if not received:
            first_at.append(time.monotonic())
        received.extend(part)
    connection.close()

thread = threading.Thread(target=accept_and_read)
thread.start()
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.bind(("127.0.0.1", 40130))
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 4450))
started = time.monotonic()
client.sendall(hello[:73])
time.sleep(0.01)
os.kill(pid, signal.SIGTERM)
deadline = time.monotonic() + 0.06
while not first_at and time.monotonic() < deadline:
    time.sleep(0.001)
if not first_at:
    raise SystemExit("ОШИБКА: SIGTERM не освободил удержанный пакет вовремя")
if first_at[0] - started >= 0.09:
    raise SystemExit("ОШИБКА: удержанный пакет ждал таймаут 100 мс вместо завершения по SIGTERM")
client.sendall(hello[73:])
thread.join(2)
client.close()
server.close()
if thread.is_alive() or bytes(received) != hello:
    raise SystemExit("ОШИБКА: штатное завершение по сигналу потеряло остаток удержанного потока")
print("ПРОЙДЕНО: SIGTERM освободил удержанные пакеты NFQUEUE до выхода демона")
PY
if wait "$R2OD_HOLD_PID"; then
    R2OD_HOLD_PID=
else
    cat "$WORK/r2o-datapath-hold.log" >&2
    echo "ОШИБКА: r2o-datapath не завершился корректно после SIGTERM" >&2
    exit 1
fi

ip netns exec "$NS" nft add rule inet r2o output ip6 daddr ::1 udp dport 4443 queue num 65529 bypass
ip netns add "$PEER_NS"
ip link add "$R2O_VETH_CLIENT" type veth peer name "$R2O_VETH_PEER"
ip link set "$R2O_VETH_CLIENT" netns "$NS"
ip link set "$R2O_VETH_PEER" netns "$PEER_NS"
ip netns exec "$NS" ip link set "$R2O_VETH_CLIENT" up
ip netns exec "$NS" ip -6 addr add 2001:db8:100::1/64 dev "$R2O_VETH_CLIENT" noprefixroute
ip netns exec "$PEER_NS" ip link set lo up
ip netns exec "$PEER_NS" ip link set "$R2O_VETH_PEER" up
ip netns exec "$PEER_NS" ip -6 addr add 2001:db8:100::2/64 dev "$R2O_VETH_PEER"
r2o_ipv6_addresses_ready=0
r2o_ipv6_address_wait=0
while [ "$r2o_ipv6_address_wait" -lt 100 ]; do
    if ! ip netns exec "$NS" ip -6 addr show dev "$R2O_VETH_CLIENT" | grep -q tentative && \
        ! ip netns exec "$PEER_NS" ip -6 addr show dev "$R2O_VETH_PEER" | grep -q tentative; then
        r2o_ipv6_addresses_ready=1
        break
    fi
    sleep 0.02
    r2o_ipv6_address_wait=$((r2o_ipv6_address_wait + 1))
done
[ "$r2o_ipv6_addresses_ready" -eq 1 ] || {
    echo "ОШИБКА: IPv6 адреса veth не завершили DAD" >&2
    exit 1
}
ip netns exec "$NS" ip -6 rule add priority 10000 fwmark 0x123/0xffffffff lookup 100
ip netns exec "$NS" ip -6 route add 2001:db8:100::/64 dev "$R2O_VETH_CLIENT" table 100
ip netns exec "$NS" nft add rule inet r2o output ip6 daddr 2001:db8:100::2 udp dport 4443 queue num 65529 bypass
ip netns exec "$NS" nft add rule inet r2o input ip6 saddr 2001:db8:100::2 udp sport 4443 queue num 65529 bypass
ip netns exec "$NS" nft 'add chain inet r2o ipv6_fragments { type filter hook prerouting priority -450; policy accept; }'
ip netns exec "$NS" nft 'add rule inet r2o ipv6_fragments ip6 nexthdr ipv6-frag counter queue num 65529'
ip netns exec "$NS" ip -6 route get 2001:db8:100::2 mark 0x123 | grep -F "dev $R2O_VETH_CLIENT" | grep -Fq 'table 100'
ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue 65529 --family ipv6 --plan "$WORK/quicdeny.r2op" \
    --mark "$IPV6_QUIC_MARK" \
    >"$WORK/r2o-datapath-ipv6.log" 2>&1 &
R2OD_IPV6_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_IPV6_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-ipv6.log" >&2
    exit 1
fi

ip netns exec "$NS" python3 - "$FIXTURE" <<'PY'
import socket
import sys

server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
server.bind(("::1", 4443))
server.settimeout(0.5)
client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
with open(sys.argv[1], "rb") as source:
    client.sendto(source.read(), ("::1", 4443))
try:
    server.recvfrom(4096)
except socket.timeout:
    print("ПРОЙДЕНО: r2o-datapath отбросил проверенный IPv6 QUIC Initial через NFQUEUE")
else:
    raise SystemExit("ОШИБКА: пакет qdeny дошёл до UDP-сервера")
PY

cat >"$WORK/ipv6-echo.py" <<'PY'
import socket
import sys

server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
server.bind(("2001:db8:100::2", 4443))
with open(sys.argv[1], "w", encoding="ascii") as ready:
    ready.write("ready")
server.settimeout(3)
payload, peer = server.recvfrom(4096)
server.sendto(payload, peer)
PY
ip netns exec "$PEER_NS" python3 "$WORK/ipv6-echo.py" "$WORK/ipv6-peer-ready" \
    >"$WORK/ipv6-peer.log" 2>&1 &
PEER_SERVER_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -f "$WORK/ipv6-peer-ready" ] && break
    kill -0 "$PEER_SERVER_PID" 2>/dev/null || {
        cat "$WORK/ipv6-peer.log" >&2
        exit 1
    }
    sleep 0.05
done
[ -f "$WORK/ipv6-peer-ready" ] || {
    cat "$WORK/ipv6-peer.log" >&2
    echo "ОШИБКА: IPv6 echo-сервер не запустился" >&2
    exit 1
}
if ! ip netns exec "$NS" python3 - "$FIXTURE" "$WORK/proc-nf-conntrack-unavailable" <<'PY'
import socket
import sys

client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
client.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x123)
client.settimeout(2)
initial = open(sys.argv[1], "rb").read()
payload = initial + bytes(4096 - len(initial))
client.sendto(payload, ("2001:db8:100::2", 4443))
try:
    reply, _ = client.recvfrom(4096)
except socket.timeout:
    raise SystemExit("ОШИБКА: route-mark IPv6 request/reply не прошёл через NFQUEUE")
if reply != payload:
    raise SystemExit("ОШИБКА: route-mark IPv6 echo отличается от исходного QUIC Initial")
PY
then
    cat "$WORK/ipv6-peer.log" "$WORK/r2o-datapath-ipv6.log" >&2
    exit 1
fi
if ! ip netns exec "$NS" nft list chain inet r2o ipv6_fragments | grep -Eq 'counter packets [2-9][0-9]* bytes'; then
    ip netns exec "$NS" nft list chain inet r2o ipv6_fragments >&2
    echo "ОШИБКА: IPv6 fragment queue не приняла несколько фрагментов" >&2
    exit 1
fi
wait "$PEER_SERVER_PID"
PEER_SERVER_PID=
echo "ПРОЙДЕНО: marked IPv6 4-KiB request/reply прошёл policy route, fragment NFQUEUE и reassembly"

kill -TERM "$R2OD_IPV6_PID"
if wait "$R2OD_IPV6_PID"; then
    R2OD_IPV6_PID=
else
    cat "$WORK/r2o-datapath-ipv6.log" >&2
    echo "ОШИБКА: IPv6 route-gate datapath не завершился после SIGTERM" >&2
    exit 1
fi
ip netns exec "$NS" ip -6 addr add 2001:db8:100::10/128 dev "$R2O_VETH_CLIENT" nodad
ip netns exec "$NS" ip -6 route replace default dev "$R2O_VETH_CLIENT"
ip netns exec "$NS" nft add table ip6 r2o_nat
ip netns exec "$NS" nft 'add chain ip6 r2o_nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
ip netns exec "$NS" nft add rule ip6 r2o_nat postrouting meta mark != 119 ip6 saddr 2001:db8:100::1 ip6 daddr 2001:db8:100::2 udp dport 4453 snat to 2001:db8:100::10
ip netns exec "$NS" nft 'add chain inet r2o ipv6_nat_fragments { type filter hook output priority -450; policy accept; }'
ip netns exec "$NS" nft add rule inet r2o ipv6_nat_fragments meta mark 119 ip6 saddr 2001:db8:100::10 ip6 nexthdr ipv6-frag counter
ip netns exec "$NS" nft add rule inet r2o output meta mark != 119 ip6 daddr 2001:db8:100::2 udp dport 4453 counter queue num "$IPV6_NAT_QUEUE"
ip netns exec "$NS" "$R2OD_BIN" --check --plan "$WORK/quic-ipfrag.r2op" >/dev/null
ip netns exec "$NS" "$R2OD_BIN" \
    --mode apply --queue "$IPV6_NAT_QUEUE" --family ipv6 --plan "$WORK/quic-ipfrag.r2op" \
    --mark 119 --queue-len 32 --stats 0 \
    >"$WORK/r2o-datapath-ipv6-nat.log" 2>&1 &
R2OD_IPV6_NAT_PID=$!
sleep 0.2
if ! kill -0 "$R2OD_IPV6_NAT_PID" 2>/dev/null; then
    cat "$WORK/r2o-datapath-ipv6-nat.log" >&2
    exit 1
fi

cat >"$WORK/ipv6-nat-capture.py" <<'PY'
import socket
import sys

ready_path = sys.argv[1]
udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
udp.bind(("2001:db8:100::2", 4453))
udp.settimeout(3)
with open(ready_path, "w", encoding="ascii") as ready:
    ready.write("ready")
first, peer = udp.recvfrom(4096)
if peer[0] != "2001:db8:100::10":
    raise SystemExit(f"ОШИБКА: conntrack NAT не перевёл source IPv6: {peer!r}")
print("conntrack first packet source:", peer)
udp.sendto(b"ack", peer)
second, second_peer = udp.recvfrom(4096)
if second != first or second_peer[0] != "2001:db8:100::10":
    raise SystemExit("ОШИБКА: conntrack-mapped IPv6 fragments не собрал UDP-сервер")
print("IPv6 UDP fragments reassembled with the conntrack-mapped source")
PY
ip netns exec "$PEER_NS" python3 "$WORK/ipv6-nat-capture.py" "$WORK/ipv6-nat-ready" \
    >"$WORK/ipv6-nat-capture.log" 2>&1 &
IPV6_NAT_CAPTURE_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -f "$WORK/ipv6-nat-ready" ] && break
    kill -0 "$IPV6_NAT_CAPTURE_PID" 2>/dev/null || {
        cat "$WORK/ipv6-nat-capture.log" >&2
        exit 1
    }
    sleep 0.05
done
[ -f "$WORK/ipv6-nat-ready" ] || {
    cat "$WORK/ipv6-nat-capture.log" >&2
    echo "ОШИБКА: conntrack capture listener не запустился" >&2
    exit 1
}
if ! ip netns exec "$NS" python3 - "$FIXTURE" "$WORK/proc-nf-conntrack-unavailable" <<'PY'
import ipaddress
import socket
import sys
import time

client = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
client.bind(("2001:db8:100::1", 40100))
client.settimeout(2)
payload = open(sys.argv[1], "rb").read()
destination = ("2001:db8:100::2", 4453)
client.sendto(payload, destination)
if client.recvfrom(128)[0] != b"ack":
    raise SystemExit("ОШИБКА: первый IPv6 conntrack NAT flow не прошёл")
translated = "2001:db8:100::10"
try:
    table = open("/proc/net/nf_conntrack", encoding="ascii")
except FileNotFoundError:
    open(sys.argv[2], "w", encoding="ascii").close()
    print("proc conntrack table is unavailable; NAT is verified by the UDP peer")
else:
    with table:
        entries = []
        for line in table:
            fields = {}
            for field in line.split():
                if "=" in field:
                    key, value = field.split("=", 1)
                    fields.setdefault(key, []).append(value)
            if (
                fields.get("sport", [""])[0] == "40100"
                and fields.get("dport", [""])[0] == "4453"
                and len(fields.get("dst", [])) > 1
                and ipaddress.IPv6Address(fields["dst"][1]) == ipaddress.IPv6Address(translated)
            ):
                entries.append(line)
    if not entries:
        raise SystemExit("proc conntrack does not contain this IPv6 SNAT mapping")
    print("proc conntrack confirmed IPv6 SNAT mapping for the first flow")
time.sleep(0.05)
client.sendto(payload, destination)
PY
then
    cat "$WORK/ipv6-nat-capture.log" "$WORK/r2o-datapath-ipv6-nat.log" >&2
    exit 1
fi
if ! ip netns exec "$NS" nft list chain inet r2o output | grep -Eq 'dport 4453 counter packets [1-9][0-9]* bytes'; then
    ip netns exec "$NS" nft list chain inet r2o output >&2
    echo "ОШИБКА: conntrack probe не дошёл до выделенного NFQUEUE правила" >&2
    exit 1
fi
if ! wait "$IPV6_NAT_CAPTURE_PID"; then
    cat "$WORK/ipv6-nat-capture.log" "$WORK/r2o-datapath-ipv6-nat.log" >&2
    exit 1
fi
IPV6_NAT_CAPTURE_PID=
if [ -f "$WORK/proc-nf-conntrack-unavailable" ]; then
    echo "ПРОПУЩЕНО: conntrack-mapped IPv6 fragment counter недоступен без /proc/net/nf_conntrack"
elif ! ip netns exec "$NS" nft list chain inet r2o ipv6_nat_fragments | grep -Eq 'counter packets [2-9][0-9]* bytes'; then
    ip netns exec "$NS" nft list chain inet r2o ipv6_nat_fragments >&2
    echo "ОШИБКА: локальный OUTPUT не увидел несколько conntrack-mapped IPv6 fragments" >&2
    exit 1
else
    echo "ПРОЙДЕНО: proc conntrack переписал IPv6 fragment source до peer reassembly"
fi
kill -TERM "$R2OD_IPV6_NAT_PID"
if wait "$R2OD_IPV6_NAT_PID"; then
    R2OD_IPV6_NAT_PID=
else
    cat "$WORK/r2o-datapath-ipv6-nat.log" >&2
    echo "ОШИБКА: IPv6 conntrack datapath не завершился после SIGTERM" >&2
    exit 1
fi
R2OD_BIN="$R2OD_BIN" sh "$SCRIPT_DIR/test-nfq-ipv6-forward-netns.sh"

cat >"$WORK/nfqueue-overflow-probe.py" <<'PY'
import os
import signal
import socket
import sys
import time

pid = int(sys.argv[1])
family = sys.argv[2]
port = int(sys.argv[3])
expected = int(sys.argv[4])
payload = open(sys.argv[5], "rb").read()
socket_family = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
address = "::1" if family == "ipv6" else "127.0.0.1"
destination = (address, port, 0, 0) if family == "ipv6" else (address, port)
server = socket.socket(socket_family, socket.SOCK_DGRAM)
server.bind(destination)
server.setblocking(False)
client = socket.socket(socket_family, socket.SOCK_DGRAM)

def drain():
    received = 0
    while True:
        try:
            server.recvfrom(65535)
            received += 1
        except BlockingIOError:
            return received

os.kill(pid, signal.SIGSTOP)
try:
    for _ in range(100):
        with open(f"/proc/{pid}/status", encoding="ascii") as status:
            state = next(line.split()[1] for line in status if line.startswith("State:"))
        if state == "T":
            break
        time.sleep(0.005)
    else:
        raise SystemExit("ОШИБКА: datapath не остановился перед переполнением NFQUEUE")
    for _ in range(8):
        client.sendto(payload, destination)
    time.sleep(0.15)
    while_stopped = drain()
    if while_stopped != expected:
        raise SystemExit(
            f"ОШИБКА: при остановленном datapath ожидалось {expected} принятых overflow-пакетов, получено {while_stopped}"
        )
finally:
    os.kill(pid, signal.SIGCONT)

time.sleep(0.2)
after_resume = drain()
if after_resume != 1:
    raise SystemExit(f"ОШИБКА: после resume ожидался один принятый queued-пакет, получено {after_resume}")
print(f"stopped overflow accepted={while_stopped}, after resume={after_resume}")
PY

run_nfqueue_overflow_case() {
    overflow_family=$1
    overflow_queue=$2
    overflow_port=$3
    expected_overflow=$4
    no_fail_open=$5
    if [ "$overflow_family" = "ipv6" ]; then
        family_name=IPv6
    else
        family_name=IPv4
    fi
    overflow_log="$WORK/r2o-datapath-overflow-$overflow_queue.log"
    if [ "$no_fail_open" -eq 1 ]; then
        ip netns exec "$NS" "$R2OD_BIN" \
            --mode apply --queue "$overflow_queue" --family "$overflow_family" --plan "$WORK/tcp-empty.r2op" --plan "$WORK/tcp-empty.r2op" \
            --mark 119 --queue-len 1 --stats 0 --no-fail-open \
            >"$overflow_log" 2>&1 &
        fail_open_setting=выключен
    else
        ip netns exec "$NS" "$R2OD_BIN" \
            --mode apply --queue "$overflow_queue" --family "$overflow_family" --plan "$WORK/tcp-empty.r2op" --plan "$WORK/tcp-empty.r2op" \
            --mark 119 --queue-len 1 --stats 0 \
            >"$overflow_log" 2>&1 &
        fail_open_setting=включён
    fi
    R2OD_OVERFLOW_PID=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        grep -Fq "r2o-datapath: очередь $overflow_queue, $family_name" "$overflow_log" && break
        kill -0 "$R2OD_OVERFLOW_PID" 2>/dev/null || {
            cat "$overflow_log" >&2
            exit 1
        }
        sleep 0.05
    done
    if ! grep -Fq "fail-open $fail_open_setting" "$overflow_log"; then
        cat "$overflow_log" >&2
        echo "ОШИБКА: NFQUEUE не подтвердила настройку fail-open $fail_open_setting" >&2
        exit 1
    fi
    if ! ip netns exec "$NS" python3 "$WORK/nfqueue-overflow-probe.py" \
        "$R2OD_OVERFLOW_PID" "$overflow_family" "$overflow_port" "$expected_overflow" "$FIXTURE"; then
        cat "$overflow_log" >&2
        exit 1
    fi
    if ! ip netns exec "$NS" nft list chain inet r2o output | \
        grep -Eq "udp dport $overflow_port .*counter packets 8 bytes"; then
        ip netns exec "$NS" nft list chain inet r2o output >&2
        echo "ОШИБКА: overflow probe не передал все датаграммы в NFQUEUE $overflow_queue" >&2
        exit 1
    fi
    kill -TERM "$R2OD_OVERFLOW_PID"
    if wait "$R2OD_OVERFLOW_PID"; then
        R2OD_OVERFLOW_PID=
    else
        cat "$overflow_log" >&2
        echo "ОШИБКА: datapath NFQUEUE $overflow_queue не завершился после SIGTERM" >&2
        exit 1
    fi
    echo "ПРОЙДЕНО: NFQUEUE $family_name queue-len=1 fail-open $fail_open_setting: overflow=$expected_overflow/7, queued=1 после resume"
}

run_nfqueue_overflow_case ipv4 "$FAILOPEN_QUEUE" "$FAILOPEN_PORT" 7 0
run_nfqueue_overflow_case ipv4 "$NO_FAIL_OPEN_QUEUE" "$NO_FAIL_OPEN_PORT" 0 1
run_nfqueue_overflow_case ipv6 "$FAILOPEN6_QUEUE" "$FAILOPEN6_PORT" 7 0
run_nfqueue_overflow_case ipv6 "$NO_FAIL_OPEN6_QUEUE" "$NO_FAIL_OPEN6_PORT" 0 1

kill -TERM "$R2OD_OBSERVE_PID"
if wait "$R2OD_OBSERVE_PID"; then
    R2OD_OBSERVE_PID=
else
    cat "$WORK/r2o-datapath-observe.log" >&2
    echo "ОШИБКА: режим наблюдения не завершился после SIGTERM" >&2
    exit 1
fi
if ! grep -Eq '^r2o-datapath: TCP-потоки [0-9]+ из 2048 \(отказов [0-9]+\), UDP-потоки [1-9][0-9]* из 2048 \(отказов 0\)$' \
    "$WORK/r2o-datapath-observe.log"; then
    cat "$WORK/r2o-datapath-observe.log" >&2
    echo "ОШИБКА: runtime не сохранил UDP-потоки из NFQUEUE в итоговой сводке" >&2
    exit 1
fi
echo "ПРОЙДЕНО: UDP-потоки из NFQUEUE сохранены и показаны в итоговой сводке"

cat "$WORK/r2o-datapath.log" "$WORK/r2o-datapath-udplen.log" "$WORK/r2o-datapath-tcp.log" "$WORK/r2o-datapath-tcp6.log" "$WORK/r2o-datapath-tcp-delay.log" "$WORK/r2o-datapath-control.log" "$WORK/r2o-datapath-control-restarted.log" "$WORK/r2o-datapath-voice.log" "$WORK/r2o-datapath-observe.log" "$WORK/r2o-controller-observe.log" "$WORK/r2o-datapath-hold.log" "$WORK/r2o-datapath-ipv6.log" "$WORK/r2o-datapath-ipv6-nat.log" "$WORK/r2o-datapath-overflow-$FAILOPEN_QUEUE.log" "$WORK/r2o-datapath-overflow-$NO_FAIL_OPEN_QUEUE.log" "$WORK/r2o-datapath-overflow-$FAILOPEN6_QUEUE.log" "$WORK/r2o-datapath-overflow-$NO_FAIL_OPEN6_QUEUE.log"
