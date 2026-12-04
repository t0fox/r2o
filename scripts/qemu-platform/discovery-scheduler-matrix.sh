#!/bin/sh
# Run inside the disposable QEMU guest used for comparative measurements.
set -eu
script_root=$(cd -- "$(dirname -- "$0")/.." && pwd)
exec bash -s -- "$script_root" "$0" "$@" <<'MATRIX'
set -eu
script_root=$1
script_name=$2
shift 2

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: sudo sh $script_name MAIN_BIN_DIR [FIRST_STAGE_BIN_DIR] CANDIDATE_BIN_DIR" >&2
    exit 2
fi

bin_dirs=()
for directory do
    bin_dirs+=("$(realpath "$directory")")
done
variant_count=${#bin_dirs[@]}
if [ "$variant_count" -eq 2 ]; then
    labels=(main candidate)
else
    labels=(main first-stage candidate)
fi
for directory in "${bin_dirs[@]}"; do
    test -x "$directory/r2o-controller" && test -x "$directory/r2o-datapath" || {
        echo "Missing controller or datapath in $directory" >&2
        exit 2
    }
done

allowed=$(getconf _NPROCESSORS_ONLN)
case "$allowed" in
    1|2|4|8) ;;
    *) echo "Boot a QEMU guest with 1, 2, 4 or 8 vCPUs (found $allowed)" >&2; exit 2 ;;
esac
read -r -a targets <<<"${R2O_MATRIX_TARGETS:-1 2 4 8 16 32}"
read -r -a profiles <<<"${R2O_MATRIX_PROFILES:-idle skew short sustained https}"
repeats=${R2O_MATRIX_REPEATS:-5}
if [[ ! $repeats =~ ^[1-9][0-9]?$ ]]; then
    echo "R2O_MATRIX_REPEATS must be between 1 and 99" >&2
    exit 2
fi

results=$(mktemp -d "${TMPDIR:-/tmp}/r2o-scheduler-ab.XXXXXX")
printf 'results=%s vcpus=%s\n' "$results" "$allowed"
{
    uname -a
    cat /proc/meminfo
    for directory in "${bin_dirs[@]}"; do
        wc -c "$directory/r2o-controller" "$directory/r2o-datapath"
        sha256sum "$directory/r2o-controller" "$directory/r2o-datapath"
    done
} >"$results/environment"
failures=0
for profile in "${profiles[@]}"; do
    body=bulk
    seconds=24
    case "$profile" in
        idle) rate=0; cpu_profile= ;;
        skew|short|sustained) rate=0; cpu_profile=$profile ;;
        https) rate=${R2O_MATRIX_HTTPS_RATE:-24}; cpu_profile= ;;
        https-small) rate=${R2O_MATRIX_HTTPS_RATE:-24}; cpu_profile=; body=small; seconds=12 ;;
        https-skew|https-short|https-sustained)
            rate=${R2O_MATRIX_HTTPS_RATE:-24}
            cpu_profile=${profile#https-}
            ;;
        *) echo "Unknown profile $profile" >&2; exit 2 ;;
    esac
    for count in "${targets[@]}"; do
        for ((rep = 0; rep < repeats; rep++)); do
            for ((slot = 0; slot < variant_count; slot++)); do
                variant=$(((slot + rep) % variant_count))
                directory=${bin_dirs[variant]}
                log="$results/vcpu$allowed-$count-$profile-$rep-${labels[variant]}.log"
                if env R2O_DISCOVERY_MEASURE="$script_root/qemu-platform/measure-discovery.sh" \
                    R2O_DISCOVERY_MEASURE_MODE=parallel R2O_DISCOVERY_TARGETS="$count" \
                    R2O_DISCOVERY_MEASURE_TIMEOUT_CS="${R2O_DISCOVERY_MEASURE_TIMEOUT_CS:-24000}" \
                    R2O_DISCOVERY_CPU_LOAD_SCRIPT="$script_root/qemu-platform/discovery-cpu-load.py" \
                    R2O_DISCOVERY_CPU_PROFILE="$cpu_profile" \
                    R2O_DISCOVERY_HTTPS_TRACE="$script_root/qemu-platform/https-phase-trace.py" \
                    R2O_DISCOVERY_HTTPS_RATE="$rate" R2O_DISCOVERY_HTTPS_BODY="$body" \
                    R2O_DISCOVERY_HTTPS_SECONDS="${R2O_DISCOVERY_HTTPS_SECONDS:-$seconds}" \
                    R2O_DISCOVERY_RESOURCE_TRACE="${R2O_DISCOVERY_RESOURCE_TRACE:-1}" \
                    bash "$script_root/test-geneva-midpoint-netns.sh" \
                    "$directory/r2o-datapath" "$directory/r2o-controller" --lan-discovery >"$log" 2>&1
                then
                    printf 'ok %s\n' "$log"
                else
                    printf 'failed %s\n' "$log" >&2
                    failures=$((failures + 1))
                fi
            done
        done
    done
done
printf 'failed_runs=%s results=%s\n' "$failures" "$results"
test "$failures" -eq 0
MATRIX
