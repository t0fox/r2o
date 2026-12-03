#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SCHEDULER=$ROOT/router/r2o-update-scheduler.sh
[ -x "$SCHEDULER" ] || { echo "планировщик обновлений отсутствует или не исполняемый" >&2; exit 2; }
TEMP=$(mktemp -d)
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    rm -rf "$TEMP"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

cat > "$TEMP/manager" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$EVENTS"
EOF
chmod 0755 "$TEMP/manager"
EVENTS="$TEMP/events" R2O_DIR="$TEMP/root" R2O_MANAGER="$TEMP/manager" R2O_INIT="$TEMP/init" \
    sh "$SCHEDULER" 0
printf '%s\n' exec --root "$TEMP/root" --component r2o-manager -- \
    update-schedule --root "$TEMP/root" --service "$TEMP/init" --enabled 0 > "$TEMP/expected"
cmp "$TEMP/events" "$TEMP/expected"

cd "$ROOT"
cargo test --locked -p r2o-manager scheduler --lib
cargo test --locked -p r2o-manager automatic_retry_is_blocked_only_for_the_recorded_bad_release --lib
