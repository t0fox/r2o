#!/usr/bin/env bash
# Сравнение планов на своём TLS-сервере в двух изолированных netns.
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || { [ "$#" -eq 3 ] && [ "$3" != --discovery ] && [ "$3" != --lan-discovery ]; }; then
  echo "Использование: sudo bash $0 /путь/r2o-datapath /путь/r2o-controller [--discovery|--lan-discovery]" >&2
  exit 2
fi
unshare -n bash -s -- "$@" <<'NETNS'
set -eu
dp=$1
controller=$2
discovery=${3:-}
measure=${R2O_DISCOVERY_MEASURE:-}
measure_mode=${R2O_DISCOVERY_MEASURE_MODE:-sequential}
target_count=${R2O_DISCOVERY_TARGETS:-2}
case "$target_count" in
  0|1|2|4|8|16|32) ;;
  *) echo 'R2O_DISCOVERY_TARGETS принимает 0, 1, 2, 4, 8, 16 или 32' >&2; exit 2 ;;
esac
if [ "$target_count" -ne 2 ] && [ "$measure_mode" != parallel ]; then
  echo 'R2O_DISCOVERY_TARGETS применяется в режиме parallel' >&2
  exit 2
fi
hosts=(a.example.com b.example.net)
addresses=(198.51.100.2 198.51.100.6)
for ((target = 2; target < target_count; target++)); do
  # Короткие отдельные SNI уменьшают рост ClientHello и списка SAN в матрице.
  printf -v host 'r2ot%02d.com' "$target"
  hosts+=("$host")
  addresses+=("198.51.100.$((100 + target))")
done
load_ip=198.51.100.80
load_host=load.discovery-bench.com
load_rate=${R2O_DISCOVERY_HTTPS_RATE:-0}
trace_script=${R2O_DISCOVERY_HTTPS_TRACE:-}
trace_resources=${R2O_DISCOVERY_RESOURCE_TRACE:-0}
process_thp_disabled=${R2O_DISCOVERY_PROCESS_THP_DISABLED:-}
cpu_profile=${R2O_DISCOVERY_CPU_PROFILE:-}
cpu_load_script=${R2O_DISCOVERY_CPU_LOAD_SCRIPT:-}
case "$process_thp_disabled" in
  '') ;;
  0|1)
    if [ "$discovery" != --lan-discovery ]; then
      echo 'R2O_DISCOVERY_PROCESS_THP_DISABLED применяется с --lan-discovery' >&2
      exit 2
    fi
    ;;
  *) echo 'R2O_DISCOVERY_PROCESS_THP_DISABLED принимает 0 или 1' >&2; exit 2 ;;
esac
if [ -n "$cpu_profile" ] && { [ -z "$measure" ] || [ ! -r "$cpu_load_script" ]; }; then
  echo 'Профиль CPU требует R2O_DISCOVERY_MEASURE и R2O_DISCOVERY_CPU_LOAD_SCRIPT' >&2
  exit 2
fi
bench_timeout=${R2O_DISCOVERY_MEASURE_TIMEOUT_CS:-9500}
if [[ ! $bench_timeout =~ ^[1-9][0-9]{0,4}$ ]] || [ "$bench_timeout" -gt 24000 ]; then
  echo 'R2O_DISCOVERY_MEASURE_TIMEOUT_CS принимает значение от 1 до 24000' >&2; exit 2
fi
if [[ ! $load_rate =~ ^(0|[1-9][0-9]{0,2})$ ]] || [ "$load_rate" -gt 200 ]; then
  echo 'R2O_DISCOVERY_HTTPS_RATE принимает целое число от 0 до 200' >&2
  exit 2
fi
if [ "$target_count" -eq 0 ] && [ "$load_rate" -eq 0 ]; then
  echo 'Ноль целей допустим только для контрольной клиентской нагрузки' >&2
  exit 2
fi
if [ "$load_rate" -ne 0 ] && { [ -z "$measure" ] || [ ! -r "$trace_script" ]; }; then
  echo 'Фоновый HTTPS требует R2O_DISCOVERY_MEASURE и R2O_DISCOVERY_HTTPS_TRACE' >&2
  exit 2
fi
if [ -n "$measure" ] && [ "$discovery" != --lan-discovery ]; then
  echo 'Замер подбора требует --lan-discovery' >&2
  exit 2
fi
case "$measure_mode" in
  sequential) ;;
  parallel) [ -n "$measure" ] || { echo 'Параллельный замер требует R2O_DISCOVERY_MEASURE' >&2; exit 2; } ;;
  *) echo 'R2O_DISCOVERY_MEASURE_MODE принимает sequential или parallel' >&2; exit 2 ;;
esac
namespace_lifetime=110
if [ -n "$measure" ]; then
  namespace_lifetime=300
fi
lab=$(mktemp -d "${TMPDIR:-/tmp}/geneva-netns.XXXXXX")
echo "$lab"
daemon=
server=
watcher=
lan=
load_pid=
trace_pid=
cpu_load_pid=
unshare -n sleep "$namespace_lifetime" &
peer=$!
cleanup() {
  for pid in "$trace_pid" "$load_pid" "$cpu_load_pid" "$watcher" "$daemon" "$server" "$peer" "$lan"; do
     if test -n "$pid"; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT
sleep .1
ip link set lo up
ip link add veth0 type veth peer name veth1
ip link set veth1 netns "$peer"
ip link set veth0 up
ip addr add 198.51.100.1/30 dev veth0
# Датапат сверяет интерфейс с маршрутом по умолчанию внутри netns.
ip route add default dev veth0
nsenter -t "$peer" -n ip link set lo up
nsenter -t "$peer" -n ip link set veth1 up
nsenter -t "$peer" -n ip addr add 198.51.100.2/30 dev veth1
if [ "$discovery" = --lan-discovery ]; then
  unshare -n sleep "$namespace_lifetime" &
  lan=$!
  sleep .1
  ip link add rlan type veth peer name client
  ip link set client netns "$lan"
  ip addr add 203.0.113.1/30 dev rlan
  ip link set rlan up
  nsenter -t "$lan" -n ip link set lo up
  nsenter -t "$lan" -n ip link set client up
  nsenter -t "$lan" -n ip addr add 203.0.113.2/30 dev client
  nsenter -t "$lan" -n ip route add default via 203.0.113.1
  nsenter -t "$peer" -n ip route add 203.0.113.0/30 via 198.51.100.1
  sysctl -qw net.ipv4.ip_forward=1
  nsenter -t "$lan" -n sysctl -qw net.ipv4.tcp_timestamps=0
  export R2O_DIR="$lab" R2O_RUN_DIR="$lab/run" R2O_PLATFORM=openwrt FW_BACKEND=nft
  export QUEUE_NUM=52692 IPV6_ENABLED=0 PORTS=443 R2O_PLATFORM_RUNTIME=1
  export R2O_SOFTWARE_PATH_ENDPOINTS='' DNS_DISCOVERY_ENDPOINTS=''
fi
cert_san=DNS:a.example.com,DNS:b.example.net
if [ -n "$measure" ]; then
  printf 'target\taddress\n' >"$lab/targets.tsv"
  for ((target = 0; target < target_count; target++)); do
    printf '%s\t%s\n' "${hosts[target]}" "${addresses[target]}" >>"$lab/targets.tsv"
  done
  add_peer_alias() {
    nsenter -t "$peer" -n ip addr add "$1/32" dev veth1
    ip route add "$1/32" dev veth0
  }
  for ((target = 1; target < target_count; target++)); do
    add_peer_alias "${addresses[target]}"
    if [ "$target" -gt 1 ]; then
      cert_san="$cert_san,DNS:${hosts[target]}"
    fi
  done
  if [ "$load_rate" -ne 0 ]; then
    add_peer_alias "$load_ip"
    cert_san="$cert_san,DNS:$load_host"
  fi
fi
if [ -n "$discovery" ]; then
  # В этой проверке фильтр читает первый байт данных после TCP-заголовка без опций.
  sysctl -qw net.ipv4.tcp_timestamps=0
  nsenter -t "$peer" -n sysctl -qw net.ipv4.tcp_timestamps=0
fi
openssl req -x509 -newkey rsa:2048 -keyout "$lab/key.pem" -out "$lab/cert.pem" -subj /CN=a.example.com \
  -addext "subjectAltName=$cert_san" -days 1 -noenc >"$lab/key.log" 2>&1
cat >"$lab/peer.py" <<'PY'
import socket
import ssl
import sys
import threading
from pathlib import Path

root = sys.argv[1]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
context.load_cert_chain(f"{root}/cert.pem", f"{root}/key.pem")
def serve(peer):
    with peer:
        peer.settimeout(2)
        try:
            with context.wrap_socket(peer, server_side=True) as tls:
                request = tls.recv(4096)
                if not request.startswith(b"GET "):
                    return
                body = b"x" * 65536 if request.startswith(b"GET /load ") else b"verified LAN/WAN response\n"
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                            str(len(body)).encode() + b"\r\n\r\n" + body)
                tls.unwrap().close()
        except (TimeoutError, OSError):
            pass
with socket.create_server(("0.0.0.0", 443)) as listener:
    Path(root, "server.ready").touch()
    while True:
        peer, _ = listener.accept()
        threading.Thread(target=serve, args=(peer,), daemon=True).start()
PY
nsenter -t "$peer" -n python3 "$lab/peer.py" "$lab" >"$lab/server.log" 2>&1 &
server=$!
server_deadline=$((SECONDS + 10))
while [ ! -f "$lab/server.ready" ]; do
  if ! kill -0 "$server" 2>/dev/null || [ "$SECONDS" -ge "$server_deadline" ]; then
    echo 'Тестовый HTTPS-сервер не открыл порт 443' >&2
    cat "$lab/server.log" >&2
    exit 1
  fi
  sleep .1
done
client() {
  local args=()
  local host=${2:-a.example.com}
  if [ -n "$lan" ]; then args=(nsenter -t "$lan" -n); fi
  printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" |
    "${args[@]}" timeout 3s openssl s_client -connect "${3:-198.51.100.2}:443" -servername "$host" -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -groups X25519 -alpn h2 -no_ticket -CAfile "$lab/cert.pem" -verify_hostname "$host" -verify_return_error -brief -ign_eof >"$lab/$1.log" 2>&1
}
verified() {
  grep -q 'Verification: OK' "$lab/$1.log" &&
    grep -q 'HTTP/1.1 200 OK' "$lab/$1.log" &&
    grep -Fxq 'verified LAN/WAN response' "$lab/$1.log"
}
client clear
verified clear
python3 - "$lab" <<'PY'
import pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
def write(name, tag, records):
    records = [(0x0001, bytes([tag]) * 16), (0x0002, b"\x06\x01")] + records
    (root / name).write_bytes(b"R2OP" + struct.pack("!HHHH",1,15 if name == "midpoint.plan" else 5,0,len(records)) +
        b"".join(struct.pack("!HH", key, len(value)) + value for key, value in records))
write("chunk.plan", 0xb1, [(0x0109,b"\x01"),(0x010a,b""),(0x0108,struct.pack("!I",1400))] +
    [(0x0100,struct.pack("!Hh",0,pos)) for pos in range(178,1600,178)])
write("midpoint.plan", 0xc1, [(0x0112,b"\x00\x18"),(0x0100,struct.pack("!Hh",3,0))])
PY
nsenter -t "$peer" -n nft 'add table inet r2o_lab'
nsenter -t "$peer" -n nft 'add chain inet r2o_lab input { type filter hook input priority 0; policy accept; }'
if [ -n "$discovery" ]; then
  nsenter -t "$peer" -n nft 'add chain inet r2o_lab output { type filter hook output priority 0; policy accept; }'
  nsenter -t "$peer" -n nft add rule inet r2o_lab output tcp sport 443 @th,160,8 22 counter ct mark set 1
  nsenter -t "$peer" -n nft add rule inet r2o_lab input ip daddr != "$load_ip" tcp dport 443 ct mark 0 ip length '>=' 122 counter drop
else
  nsenter -t "$peer" -n nft add rule inet r2o_lab input tcp dport 443 ip length '>=' 175 counter drop
fi
if [ -z "$lan" ]; then
  nft 'add table inet r2o_lab'
  nft 'add chain inet r2o_lab output { type filter hook output priority 0; policy accept; }'
  nft 'add rule inet r2o_lab output ct state { new, established } counter'
  nft add rule inet r2o_lab output tcp dport 443 meta mark != 45 queue num 52692 bypass
  nft 'add chain inet r2o_lab input { type filter hook input priority 0; policy accept; }'
  nft add rule inet r2o_lab input tcp sport 443 queue num 52692 bypass
fi
client blocked || true
if grep -q 'CONNECTION ESTABLISHED' "$lab/blocked.log"; then echo 'Контрольная блокировка не сработала'; exit 1; fi
start_discovery_daemon() {
  if [ -z "$process_thp_disabled" ]; then
    exec "$@"
  fi
  # Linux сохраняет настройку THP при exec и наследует её в дочерних процессах.
  exec python3 -c '
import ctypes
import os
import sys

PR_SET_THP_DISABLE = 41
PR_GET_THP_DISABLE = 42
prctl = ctypes.CDLL(None, use_errno=True).prctl
prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
setting = int(sys.argv[1])
if prctl(PR_SET_THP_DISABLE, setting, 0, 0, 0) < 0:
    raise OSError(ctypes.get_errno(), "PR_SET_THP_DISABLE")
if prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) != setting:
    raise RuntimeError("PR_GET_THP_DISABLE returned a different policy")
os.execvp(sys.argv[2], sys.argv[2:])
' "$process_thp_disabled" "$@"
}
if [ -n "$discovery" ]; then
  start_discovery_daemon "$dp" --mode apply --queue 52692 --family ipv4 --mark 45 --probe-mark 46 --controller-only --control "$lab/dp.sock" >"$lab/datapath.log" 2>&1 &
  daemon=$!
  sleep .3
  if [ -n "$lan" ]; then
    "$dp" --platform up
    "$dp" --platform status
  fi
  diag_args=(--no-diagnostics)
  if [ -n "$measure" ] && [ "${R2O_DISCOVERY_MEASURE_DIAGNOSTICS:-0}" = 1 ]; then
    mkdir -m 700 "$lab/diagnostics"
    (umask 077; touch "$lab/diagnostics/enabled")
    diag_args=()
  fi
  start_discovery_daemon "$controller" --serve "$lab/dp.sock" "$lab/catalog.json" --discover --mark 46 --measure-mark 46 \
    --live "$lab/discovery.json" "${diag_args[@]}" >"$lab/controller.log" 2>&1 &
  watcher=$!
  sleep 1
  if [ -n "$measure" ]; then
    source "$measure"
    measure_log=$lab/controller.log
    request() { client "$@"; }
    application() { verified "$@"; }
    measure_resources() {
      cat /proc/uptime || return
      awk '/^cpu/ { print }' /proc/stat || return
      awk '$1 == 52692 {print; found=1} END {exit !found}' /proc/net/netfilter/nfnetlink_queue || return
      for pid in "$watcher" "$daemon"; do
        cat "/proc/$pid/stat" || return
        awk '/^(VmRSS|VmHWM|Threads):/ { print }' "/proc/$pid/status" || return
        if [ -r "/proc/$pid/smaps_rollup" ]; then
          awk '/^(Pss|Pss_Anon|AnonHugePages):/ { print }' "/proc/$pid/smaps_rollup" || return
        fi
      done
    }
    if [ -n "$cpu_profile" ]; then
      python3 "$cpu_load_script" "$cpu_profile" "$lab/cpu-load.txt" >"$lab/cpu-load.log" 2>&1 &
      cpu_load_pid=$!
      for ((attempt = 0; attempt < 50; attempt++)); do
        [ ! -s "$lab/cpu-load.txt" ] || break
        kill -0 "$cpu_load_pid" 2>/dev/null || { cat "$lab/cpu-load.log"; exit 1; }
        sleep .1
      done
      [ -s "$lab/cpu-load.txt" ] || { cat "$lab/cpu-load.log"; exit 1; }
    fi
    measure_resources >"$lab/resources.before"
    if [ "$trace_resources" = 1 ]; then
      (
        while kill -0 "$watcher" "$daemon" 2>/dev/null; do
          printf 'sample_cs=%s\n' "$(discovery_clock_cs)"
          measure_resources || exit 1
          cat /proc/softirqs /proc/interrupts
          if [ -r "$lab/discovery.json" ]; then
            cat "$lab/discovery.json"
            printf '\n'
          fi
          sleep 1
        done
      ) >"$lab/resources.timeline" &
      trace_pid=$!
    fi
    result=0
    if [ "$load_rate" -ne 0 ]; then
      nsenter -t "$lan" -n python3 "$trace_script" "$load_ip" "$load_host" "$lab/cert.pem" \
        "$load_rate" "${R2O_DISCOVERY_HTTPS_SECONDS:-24}" \
        --body "${R2O_DISCOVERY_HTTPS_BODY:-bulk}" >"$lab/https.tsv" &
      load_pid=$!
    fi
    if [ "$measure_mode" = parallel ]; then
      started=$(discovery_clock_cs)
      target_pids=()
      for ((target = 0; target < target_count; target++)); do
        measure_discovery "parallel-$((target + 1))" "${hosts[target]}" "${addresses[target]}" \
          "$lab" "$measure_log" "$watcher" "$daemon" "$started" &
        target_pids+=("$!")
      done
      for target_pid in "${target_pids[@]}"; do
        wait "$target_pid" || result=1
      done
    else
      measure_discovery cold a.example.com 198.51.100.2 "$lab" "$measure_log" "$watcher" "$daemon" &&
        measure_discovery warm b.example.net 198.51.100.6 "$lab" "$measure_log" "$watcher" "$daemon" || result=1
    fi
    if [ -n "$load_pid" ]; then
      wait "$load_pid" || result=1
      load_pid=
    fi
    measure_resources >"$lab/resources.after" || result=1
    if [ "$result" -ne 0 ]; then
      tail -60 "$measure_log" "$lab/datapath.log"
      exit 1
    fi
    "$dp" --platform down
    exit 0
  fi
  discovery_started=$SECONDS
  client trigger || true
  # Контроллер пишет подтверждения в файл с интервалом 60 секунд.
  for ((attempt = 0; attempt < 40; attempt++)); do
    [ ! -s "$lab/catalog.json" ] || break
    kill -0 "$daemon" "$watcher"
    sleep 2
  done
  python3 - "$lab/catalog.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    catalog = json.load(source)
for box in catalog["boxes"]:
    for plan in box["plans"]:
        if not plan["enabled"] or not all(line in plan["text"].splitlines() for line in (
            "r2o-plan 1 15", "input tcp-flags PA", "split hello_middle +0", "order forward"
        )):
            continue
        if any(b["target"] == "a.example.com" and b["plan_id"] == plan["id"]
               and b["enabled"] and b["level"] == 3 for b in box["bindings"]):
            print(f"Discovery: подтверждённый план {plan['id']} сохранён")
            sys.exit(0)
sys.exit("В каталоге нет подтверждённого плана Geneva")
PY
  client recovered
  verified recovered
  echo 'После сохранения плана HTTPS прошёл'
  if [ -n "$lan" ]; then
    printf 'LAN_TLS_DISCOVERY_PASS elapsed_seconds=%s\n' "$((SECONDS - discovery_started))"
    kill "$watcher" "$daemon"
    wait "$watcher" || true
    wait "$daemon" || true
    watcher=
    daemon=
    repeat_started=$SECONDS
    "$dp" --mode apply --queue 52692 --family ipv4 --mark 45 --probe-mark 46 --controller-only --control "$lab/dp.sock" >"$lab/datapath-repeat.log" 2>&1 &
    daemon=$!
    for ((attempt = 0; attempt < 30; attempt++)); do
        "$dp" --platform status >/dev/null 2>&1 && [ -S "$lab/dp.sock" ] && break
        sleep .1
    done
    "$dp" --platform status
    "$controller" --serve "$lab/dp.sock" "$lab/catalog.json" --discover --mark 46 --measure-mark 46 --live "$lab/discovery-repeat.json" --no-diagnostics >"$lab/controller-repeat.log" 2>&1 &
    watcher=$!
    for ((attempt = 0; attempt < 5; attempt++)); do
        client repeat || true
        verified repeat && break
        kill -0 "$daemon" "$watcher"
        sleep 1
    done
    verified repeat
    printf 'LAN_TLS_REUSE_PASS elapsed_seconds=%s\n' "$((SECONDS - repeat_started))"
    "$dp" --platform down
  fi
  exit
fi
for plan in chunk midpoint; do
  "$dp" --mode apply --queue 52692 --family ipv4 --mark 45 --controller-only --control "$lab/$plan.sock" >"$lab/$plan-datapath.log" 2>&1 &
  daemon=$!
  sleep .3
  kill -0 "$daemon"
  "$controller" --set-name "$lab/$plan.sock" a.example.com ipv4 legacy "$lab/$plan.plan"
  "$controller" --watch "$lab/$plan.sock" >"$lab/$plan-watch.log" 2>&1 &
  watcher=$!
  sleep .1
  successes=0
  for attempt in 1 2 3 4 5; do
    client "$plan-$attempt" || true
    if verified "$plan-$attempt"; then
      successes=$((successes + 1))
    fi
  done
  kill "$watcher"; wait "$watcher" || true; watcher=
  kill "$daemon"; wait "$daemon" || true; daemon=
  applied=$(sed -nE 's/.*план применён ([^ ]+) .*план_ID=\[c1(, c1){15}\].*/\1/p' \
    "$lab/$plan-watch.log" | sort -u | wc -l)
  echo "$plan: $successes/5 HTTPS, APPLIED для Geneva в $applied потоках"
  if [ "$plan" = midpoint ]; then
    test "$successes" = 5
    test "$applied" = 5
  else
    test "$successes" = 0
    test "$applied" = 0
  fi
done
NETNS
