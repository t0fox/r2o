#!/bin/sh
# NDM hook не должен запускать полный heal и не должен опрашивать ndmc на
# каждое событие. Кеш метки политики ограничивает повторные старты.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d "${TMPDIR:-/tmp}/r2o-ndm-polling.XXXXXX")
cleanup() {
    result=$?
    rm -rf "$TEMP"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$TEMP/bin" "$TEMP/root/run" "$TEMP/root/state" "$TEMP/runtime"
CALLS=$TEMP/ndmc.calls
EVENTS=$TEMP/firewall.events
HOOK_EVENTS=$TEMP/hook.events
: >"$CALLS"
: >"$EVENTS"
: >"$HOOK_EVENTS"

cat >"$TEMP/bin/ndmc" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
cat <<'OUT'
policy, name = Policy0, description = Guest:
    mark: 1234
policy, name = Policy1, description = Office:
    mark: 00ff
OUT
EOF
chmod 0755 "$TEMP/bin/ndmc"
PATH="$TEMP/bin:$PATH"
export PATH CALLS EVENTS

# Кеш метки политики: два вызова в пределах TTL дают один запрос к ndmc.
R2O_RUN_DIR="$TEMP/root/run"
export R2O_RUN_DIR
. "$ROOT/router/r2o-policy-mark.sh"
[ "$(r2o_keenetic_policy_mark Policy0)" = 1234 ] || exit 1
[ "$(r2o_keenetic_policy_mark Policy0)" = 1234 ] || exit 1
[ "$(wc -l <"$CALLS")" -eq 1 ] || {
    echo 'policy cache did not reuse the ndmc result' >&2
    exit 1
}
R2O_KEENETIC_POLICY_TTL=0
export R2O_KEENETIC_POLICY_TTL
[ "$(r2o_keenetic_policy_mark Policy0)" = 1234 ] || exit 1
[ "$(wc -l <"$CALLS")" -eq 2 ] || {
    echo 'zero policy cache TTL did not force a refresh' >&2
    exit 1
}
[ "$(r2o_keenetic_policy_mark Policy1)" = 00ff ] || exit 1
[ "$(wc -l <"$CALLS")" -eq 3 ] || {
    echo 'policy cache ignored a different policy name' >&2
    exit 1
}

# Копия S99r2o видит тестовый firewall и политику, но heal не должен
# обращаться к ndmc: метка нужна только запуску datapath.
cp "$ROOT/router/S99r2o" "$TEMP/S99r2o"
cp "$ROOT/router/r2o-policy-mark.sh" "$TEMP/r2o-policy-mark.sh"
cat >"$TEMP/r2o-firewall.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$EVENTS"
[ "${1:-}" != backend ] || echo iptables
exit 0
EOF
chmod 0755 "$TEMP/r2o-firewall.sh"
cat >"$TEMP/config" <<EOF
MODE=observe
QUEUE_NUM=2000
QUEUE_NUM6=2001
MARK=45
PROBE_MARK=46
IPV6_ENABLED=0
PANEL_LISTEN=
AUTOUPDATE=0
TG_ENABLED=0
KEENETIC_POLICY=Policy0
STATE_DIR=$TEMP/root/state
EOF
: >"$CALLS"
: >"$EVENTS"
R2O_DIR="$TEMP/root" \
R2O_CONFIG="$TEMP/config" \
R2O_RUNTIME_DIR="$TEMP/runtime" \
R2O_FIREWALL="$TEMP/r2o-firewall.sh" \
R2O_MANAGER="$TEMP/missing-manager" \
R2O_LOG_MAINTENANCE="$TEMP/missing-log" \
R2O_PPE_ADAPTER="$TEMP/missing-ppe" \
R2O_INIT="$TEMP/S99r2o" \
    sh "$TEMP/S99r2o" heal >/dev/null 2>&1 || {
        echo 'heal failed in the test sandbox' >&2
        exit 1
    }
[ ! -s "$CALLS" ] || {
    echo 'heal queried ndmc instead of deferring the policy lookup' >&2
    exit 1
}
grep -qx 'backend' "$EVENTS" || {
    echo 'heal did not probe the firewall backend' >&2
    exit 1
}
grep -qx 'event' "$EVENTS" || {
    echo 'heal did not send the datapath event' >&2
    exit 1
}

# Быстрый путь firewall-heal не читает config и не запускает ndmc.
: >"$CALLS"
: >"$EVENTS"
R2O_DIR="$TEMP/root" \
R2O_CONFIG="$TEMP/missing-config" \
R2O_RUNTIME_DIR="$TEMP/runtime" \
R2O_MANAGER="$TEMP/missing-manager" \
R2O_LOG_MAINTENANCE="$TEMP/missing-log" \
R2O_PPE_ADAPTER="$TEMP/missing-ppe" \
R2O_INIT="$TEMP/S99r2o" \
    sh "$TEMP/S99r2o" firewall-heal >/dev/null 2>&1 || {
        echo 'firewall-heal failed in the test sandbox' >&2
        exit 1
    }
[ ! -s "$CALLS" ] || {
    echo 'firewall-heal queried ndmc' >&2
    exit 1
}
[ "$(cat "$EVENTS")" = event ] || {
    echo 'firewall-heal did not exec the event-only path' >&2
    exit 1
}

# ndm-heal — путь самого NDM hook: USB RPS и событие datapath без Telegram.
: >"$CALLS"
: >"$EVENTS"
R2O_DIR="$TEMP/root" \
R2O_CONFIG="$TEMP/config" \
R2O_RUNTIME_DIR="$TEMP/runtime" \
R2O_FIREWALL="$TEMP/r2o-firewall.sh" \
R2O_MANAGER="$TEMP/missing-manager" \
R2O_LOG_MAINTENANCE="$TEMP/missing-log" \
R2O_PPE_ADAPTER="$TEMP/missing-ppe" \
R2O_INIT="$TEMP/S99r2o" \
    sh "$TEMP/S99r2o" ndm-heal >/dev/null 2>&1 || {
        echo 'ndm-heal failed in the test sandbox' >&2
        exit 1
    }
[ ! -s "$CALLS" ] || {
    echo 'ndm-heal queried ndmc' >&2
    exit 1
}
[ "$(cat "$EVENTS")" = event ] || {
    echo 'ndm-heal did not exec the event-only path' >&2
    exit 1
}

# Сам NDM hook должен выбирать событийный путь, а не полный heal.
cat >"$TEMP/init" <<'EOF'
#!/bin/sh
printf '%s\n' "${1:-}" >>"$HOOK_EVENTS"
EOF
chmod 0755 "$TEMP/init"
HOOK_EVENTS="$HOOK_EVENTS"
export HOOK_EVENTS
table=nat R2O_INIT="$TEMP/init" sh "$ROOT/router/001-r2o.sh"
[ "$(cat "$HOOK_EVENTS")" = ndm-heal ] || {
    echo 'NDM hook did not choose ndm-heal' >&2
    exit 1
}
table=filter R2O_INIT="$TEMP/init" sh "$ROOT/router/001-r2o.sh"
[ "$(cat "$HOOK_EVENTS")" = ndm-heal ] || {
    echo 'NDM hook acted on an unrelated table' >&2
    exit 1
}

echo "NDM hook использует событийный путь, а метка политики кешируется"
