#!/bin/sh
# Вызывать в TLS-стенде с уже запущенными datapath и controller.
# Аргументы: case host address state-dir controller-log controller-pid datapath-pid [start-cs].

discovery_clock_cs() {
    IFS=' ' read -r timestamp rest </proc/uptime
    fraction=${timestamp#*.}
    printf '%s\n' "$(( ${timestamp%.*} * 100 + 1$fraction - 100 ))"
}

discovery_catalog_has() {
    grep -Fq "\"target\":\"$1\"" "$2/catalog.json" 2>/dev/null
}

measure_discovery() (
    name=$1
    host=$2
    address=$3
    measure_root=$4
    measure_log=$5
    watcher=$6
    daemon=$7
    started=${8:-$(discovery_clock_cs)}
    deadline=$((started + ${R2O_DISCOVERY_MEASURE_TIMEOUT_CS:-9500}))
    fail_measurement() {
        printf 'DISCOVERY_MEASURE_FAIL case=%s target=%s phase=%s reason=%s start_cs=%s elapsed_cs=%s\n' \
            "$name" "$host" "$1" "$2" "$started" "$(( $(discovery_clock_cs) - started ))"
        exit 1
    }
    ! discovery_catalog_has "$host" "$measure_root" || fail_measurement fixture already_cached
    (
        while ! discovery_catalog_has "$host" "$measure_root"; do
            [ "$(discovery_clock_cs)" -lt "$deadline" ] || exit 1
            sleep 1
        done
        printf '%s\n' "$(discovery_clock_cs)" >"$measure_root/$name.persisted"
    ) &
    observer=$!
    trap 'kill "$observer" 2>/dev/null || true; wait "$observer" 2>/dev/null || true' EXIT
    trigger_started=$(discovery_clock_cs)
    request "$name-trigger" "$host" "$address" || true
    if application "$name-trigger"; then
        fail_measurement fixture already_reachable
    fi
    until grep -Fq "синхронизация каталога поставлена в очередь для $host (" "$measure_log"; do
        kill -0 "$watcher" "$daemon" || fail_measurement selection service_exited
        [ "$(discovery_clock_cs)" -lt "$deadline" ] || fail_measurement selection timeout
        sleep 1
    done
    selected=$(discovery_clock_cs)
    until request "$name-response" "$host" "$address" && application "$name-response"; do
        # OpenSSL может получить всё тело перед разрывом TLS-соединения.
        application "$name-response" && break
        kill -0 "$watcher" "$daemon" || fail_measurement response service_exited
        [ "$(discovery_clock_cs)" -lt "$deadline" ] || fail_measurement response timeout
        sleep 1
    done
    delivered=$(discovery_clock_cs)
    printf 'DISCOVERY_MEASURE_RESPONSE case=%s target=%s selected_cs=%s response_cs=%s start_cs=%s trigger_cs=%s\n' \
        "$name" "$host" "$((selected-started))" "$((delivered-started))" "$started" "$trigger_started"
    wait "$observer" || fail_measurement persistence catalog_not_observed
    persisted=$(cat "$measure_root/$name.persisted") || fail_measurement persistence read_failed
    printf 'DISCOVERY_MEASURE_PASS case=%s target=%s selected_cs=%s response_cs=%s saved_cs=%s start_cs=%s trigger_cs=%s\n' \
        "$name" "$host" "$((selected-started))" "$((delivered-started))" "$((persisted-started))" "$started" "$trigger_started"
)
