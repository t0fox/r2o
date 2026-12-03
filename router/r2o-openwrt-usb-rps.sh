#!/bin/sh
# Настройка очередей физического USB WAN для жизненного цикла R2O.

USB_RPS_SYS=/sys
USB_RPS_STATE=$RUNTIME/usb-rps
USB_RPS_OPT_OUT=$ROOT/usb-rps.disabled
USB_RPS_SUPERVISOR_DISABLED=$SUPERVISOR_DISABLED

usb_rps_platform() {
    case "${R2O_PLATFORM:-}" in
        openwrt|keenetic) printf '%s\n' "$R2O_PLATFORM" ;;
        '')
            if [ -d "$1" ] && [ -x "${R2O_ENTWARE_OPKG:-/opt/bin/opkg}" ]; then
                printf 'keenetic\n'
            elif [ -r "${R2O_OPENWRT_RELEASE:-/etc/openwrt_release}" ]; then
                printf 'openwrt\n'
            else
                return 1
            fi ;;
        *) return 1 ;;
    esac
}

usb_rps_online_mask() {
    [ -r "$USB_RPS_SYS/devices/system/cpu/online" ] || return 1
    awk -F, '
        NR != 1 { exit 1 }
        {
            highest = 0
            for (i = 1; i <= NF; i++) {
                if ($i !~ /^[0-9]+(-[0-9]+)?$/) exit 1
                n = split($i, range, "-")
                first = range[1] + 0
                last = n == 1 ? first : range[2] + 0
                if (first > last || last > 65535) exit 1
                for (cpu = first; cpu <= last; cpu++) {
                    if (seen[cpu]++) exit 1
                    half = int(cpu / 16)
                    words[half] += 2 ^ (cpu % 16)
                    if (half > highest) highest = half
                    count++
                }
            }
            if (count < 2) exit 1
            # Полуслова не переполняют форматирование awk на 32-битных системах.
            group = int(highest / 2)
            if (highest % 2) printf "%x%04x", words[highest], words[highest - 1]
            else printf "%x", words[highest]
            for (group--; group >= 0; group--)
                printf ",%04x%04x", words[2 * group + 1], words[2 * group]
            printf "\n"
        }
        END { if (NR == 0) exit 1 }
    ' "$USB_RPS_SYS/devices/system/cpu/online"
}

usb_rps_identity() (
    case "$1" in ''|.|..|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    device="$USB_RPS_SYS/class/net/$1"
    driver=$(readlink "$device/device/driver") || return 1
    case "${driver##*/}" in cdc_mbim|qmi_wwan) ;; *) return 1 ;; esac
    subsystem=$(readlink "$device/device/subsystem") || return 1
    [ "${subsystem##*/}" = usb ] || return 1
    index=$(cat "$device/ifindex") || return 1
    case "$index" in ''|*[!0-9]*) return 1 ;; esac
    [ "$index" = "$(cat "$device/iflink")" ] || return 1
    physical=$(readlink -f "$device/device") || return 1
    printf '%s %s\n' "$index" "$physical"
) 2>/dev/null

usb_rps_find() (
    expected="$2 $3"
    if [ "$expected" = "$(usb_rps_identity "$1")" ]; then
        printf '%s\n' "$1"
        return 0
    fi
    [ -r "$USB_RPS_SYS/class/net/lo/ifindex" ] || return 2
    complete=1
    for candidate in "$USB_RPS_SYS"/class/net/*; do
        if ! index=$(cat "$candidate/ifindex" 2>/dev/null); then
            complete=0
            continue
        fi
        case "$index" in ''|*[!0-9]*) complete=0; continue ;; esac
        [ "$index" = "$2" ] || continue
        name=${candidate##*/}
        [ "$expected" = "$(usb_rps_identity "$name")" ] || return 2
        printf '%s\n' "$name"
        return 0
    done
    [ "$complete" = 1 ] && return 1
    return 2
)

usb_rps_valid_queue() {
    case "$1" in rx-*) ;; *) return 1 ;; esac
    case "${1#rx-}" in ''|*[!0-9]*) return 1 ;; esac
}

usb_rps_read_mask() {
    awk -F, '
        NR != 1 { exit 1 }
        {
            for (i = 1; i <= NF; i++)
                if ($i !~ /^[0-9a-fA-F]+$/ || length($i) > 8) exit 1
            if (NF == 0) exit 1
            for (i = 1; i < NF && $i ~ /^0+$/; i++) {}
            sub(/^0+/, "", $i)
            printf "%s", $i == "" ? "0" : tolower($i)
            for (i++; i <= NF; i++)
                printf ",%s%s", substr("00000000", 1, 8 - length($i)), tolower($i)
            printf "\n"
        }
        END { if (NR == 0) exit 1 }
    ' "$1" 2>/dev/null
}

usb_rps_reconcile() (
    for record in "$USB_RPS_STATE"/queue-*; do
        [ -f "$record" ] || continue
        if ! read -r name index physical queue original applied < "$record"; then
            rm -f "$record"
            continue
        fi
        if name=$(usb_rps_find "$name" "$index" "$physical"); then
            :
        else
            # Переименование сохраняет ifindex. При неполном чтении оставляем запись.
            [ "$?" -ne 1 ] || rm -f "$record"
            continue
        fi
        [ "$1" = restore ] || continue
        usb_rps_valid_queue "$queue" || continue
        case "$original" in ''|*[!0]*) continue ;; esac
        mask_file="$USB_RPS_SYS/class/net/$name/queues/$queue/rps_cpus"
        current=$(usb_rps_read_mask "$mask_file") || continue
        if [ "$current" = "$applied" ]; then
            printf '%s\n' "$original" 2>/dev/null > "$mask_file" || continue
        fi
        rm -f "$record"
    done
)

usb_rps_apply() (
    wanted=$1
    for netdev in "$USB_RPS_SYS"/class/net/*; do
        name=${netdev##*/}
        identity=$(usb_rps_identity "$name") || continue
        index=${identity%% *}
        for mask_file in "$netdev"/queues/rx-*/rps_cpus; do
            [ -w "$mask_file" ] || continue
            queue=${mask_file%/rps_cpus}
            queue=${queue##*/}
            usb_rps_valid_queue "$queue" || continue
            current=$(usb_rps_read_mask "$mask_file") || continue
            record="$USB_RPS_STATE/queue-$index-$queue"
            original=0
            if [ "$current" != 0 ]; then
                [ -f "$record" ] || continue
                read -r _ old_index physical old_queue original applied < "$record" || continue
                [ "$old_index $physical $old_queue $applied" = "$identity $queue $current" ] || continue
                [ "$current" != "$wanted" ] || continue
            fi
            [ "$identity" = "$(usb_rps_identity "$name")" ] || continue
            [ "$current" = "$(usb_rps_read_mask "$mask_file")" ] || continue
            # Запись до изменения позволяет восстановиться после прерванного запуска.
            printf '%s %s %s %s %s\n' "$name" "$identity" "$queue" "$original" "$wanted" \
                > "$USB_RPS_STATE/pending" || continue
            printf '%s\n' "$wanted" 2>/dev/null > "$mask_file" || return 1
            [ "$wanted" = "$(usb_rps_read_mask "$mask_file")" ] || return 1
            mv -f "$USB_RPS_STATE/pending" "$record" || return 1
        done
    done
)

usb_rps_finish_pending() (
    pending=$USB_RPS_STATE/pending
    [ -f "$pending" ] || return 0
    if ! read -r name index physical queue _ applied < "$pending" || ! usb_rps_valid_queue "$queue"; then
        rm -f "$pending"
        return
    fi
    if name=$(usb_rps_find "$name" "$index" "$physical"); then
        mask_file="$USB_RPS_SYS/class/net/$name/queues/$queue/rps_cpus"
        current=$(usb_rps_read_mask "$mask_file") || return 1
        if [ "$applied" = "$current" ]; then
            mv -f "$pending" "$USB_RPS_STATE/queue-$index-$queue"
            return
        fi
    else
        [ "$?" -eq 1 ] || return 1
    fi
    rm -f "$pending"
)

usb_rps_hooks() (
    [ "$USB_RPS_PLATFORM" = keenetic ] || return 0
    integration_regular "$USB_RPS_HOOK" && integration_directory "$USB_RPS_NDM" || return 0
    prepared=
    trap '[ -z "$prepared" ] || rm -f "$prepared"' EXIT
    trap 'exit 1' HUP INT TERM
    rc=0
    for dir in "$USB_RPS_NDM/wan.d" "$USB_RPS_NDM/iflayerchanged.d"; do
        if [ "$1" = install ] && ! integration_exists "$dir"; then
            mkdir -m 0755 "$dir" || { rc=1; continue; }
        fi
        integration_directory "$dir" || continue
        hook=$dir/030-r2o-usb-rps.sh
        if integration_exists "$hook"; then
            if [ "$1" = remove ] && integration_regular "$hook" && cmp -s "$USB_RPS_HOOK" "$hook"; then
                rm -f "$hook" || rc=1
            fi
            continue
        fi
        [ "$1" = install ] || continue
        prepared=$(mktemp "$USB_RPS_NDM/.r2o-usb-rps.XXXXXX") || return 1
        cat "$USB_RPS_HOOK" > "$prepared" && chmod 0755 "$prepared" || return 1
        # Ссылка публикует готовый файл и не заменяет чужой обработчик.
        ln -T "$prepared" "$hook" || rc=1
        rm -f "$prepared" || return 1
        prepared=
    done
    return "$rc"
)

usb_rps_wait_lock() {
    [ "$1" != refresh ] && [ "$lock_attempts" -lt 5 ] || return 1
    sleep 1 || return 1
    lock_attempts=$((lock_attempts + 1))
}

usb_rps_directory_lock() {
    lock_dir=$USB_RPS_STATE/lock.d
    lock_tmp=$(mktemp -d "$USB_RPS_STATE/.lock.XXXXXX") || return 1
    lock_owner=pid-$$-${lock_tmp##*.}
    trap 'rm -f "$lock_tmp/$lock_owner" "$lock_dir/$lock_owner"; rmdir "$lock_tmp" "$lock_dir" 2>/dev/null || true' EXIT
    trap 'exit 1' HUP INT TERM
    : > "$lock_tmp/$lock_owner" || return 1
    while ! mv -T "$lock_tmp" "$lock_dir" 2>/dev/null; do
        for stale in "$lock_dir"/pid-*; do
            [ -f "$stale" ] || continue
            owner=${stale##*/pid-}
            owner=${owner%%-*}
            case "$owner" in ''|*[!0-9]*) continue ;; esac
            kill -0 "$owner" 2>/dev/null && continue
            rm -f "$stale" || continue
            rmdir "$lock_dir" 2>/dev/null || true
        done
        # Публикуем каталог сразу с владельцем. Поздний rmdir чужой каталог не удалит.
        if mv -T "$lock_tmp" "$lock_dir" 2>/dev/null; then
            return 0
        fi
        usb_rps_wait_lock "$1" || return 1
    done
}

usb_rps_run() (
    if [ "$1" = start ]; then
        (umask 077; mkdir -p "$USB_RPS_STATE") || return 1
    fi
    if [ ! -e "$USB_RPS_STATE" ] && [ ! -L "$USB_RPS_STATE" ]; then
        [ "$1" != stop ] || usb_rps_hooks remove
        return
    fi
    [ -d "$USB_RPS_STATE" ] && [ ! -L "$USB_RPS_STATE" ] || return 1
    umask 077
    lock_attempts=0
    # Entware на Keenetic не гарантирует наличие flock.
    if [ "$USB_RPS_PLATFORM" = keenetic ] || ! command -v flock >/dev/null 2>&1; then
        usb_rps_directory_lock "$1" || { [ "$1" = refresh ]; return; }
    else
        exec 9> "$USB_RPS_STATE/lock" || return 1
        while ! flock -n 9; do
            usb_rps_wait_lock "$1" || { [ "$1" = refresh ]; return; }
        done
    fi
    if [ "$1" = stop ]; then
        rm -f "$USB_RPS_STATE/active" || return 1
    else
        [ ! -e "$USB_RPS_SUPERVISOR_DISABLED" ] || return 0
        [ "$1" != start ] || : > "$USB_RPS_STATE/active" || return 1
        [ -f "$USB_RPS_STATE/active" ] || return 0
    fi
    if [ "$1" = stop ] || [ -e "$USB_RPS_OPT_OUT" ]; then
        usb_rps_finish_pending || true
        usb_rps_reconcile restore
        usb_rps_hooks remove
        return $?
    fi
    hooks_rc=0
    usb_rps_hooks install || hooks_rc=1
    usb_rps_finish_pending || return 1
    usb_rps_reconcile prune
    if wanted=$(usb_rps_online_mask); then
        usb_rps_apply "$wanted" || return 1
    fi
    return "$hooks_rc"
)
