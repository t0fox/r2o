#!/bin/sh
# Настройка очередей физического USB WAN для жизненного цикла R2O.

USB_RPS_SYS=/sys
USB_RPS_RELEASE=${R2O_OPENWRT_RELEASE:-/etc/openwrt_release}
USB_RPS_STATE=$RUNTIME/usb-rps
USB_RPS_OPT_OUT=$ROOT/usb-rps.disabled
USB_RPS_SUPERVISOR_DISABLED=$SUPERVISOR_DISABLED

usb_rps_supported() {
    [ -r "$USB_RPS_RELEASE" ] || return 1
    case "$(sed -n 's/^DISTRIB_ARCH=//p' "$USB_RPS_RELEASE" | tr -d "'\"")" in
        mipsel|mipsel_*) return 0 ;;
        *) return 1 ;;
    esac
}

usb_rps_online_mask() {
    [ -r "$USB_RPS_SYS/devices/system/cpu/online" ] || return 1
    awk -F, '
        NR != 1 { exit 1 }
        {
            for (i = 1; i <= NF; i++) {
                if ($i !~ /^[0-9]+(-[0-9]+)?$/) exit 1
                n = split($i, range, "-")
                first = range[1] + 0
                last = n == 1 ? first : range[2] + 0
                if (first > last || last > 31) exit 1
                for (cpu = first; cpu <= last; cpu++) {
                    if (seen[cpu]++) exit 1
                    mask += 2 ^ cpu
                    count++
                }
            }
            if (count < 2) exit 1
            printf "%x\n", mask
        }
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
    mask=$(cat "$1" 2>/dev/null) || return 1
    case "$mask" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    printf '%s\n' "$mask" | tr 'A-F' 'a-f' | sed 's/^0*//;s/^$/0/'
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

usb_rps_run() (
    if [ "$1" = start ]; then
        usb_rps_supported || return 0
        (umask 077; mkdir -p "$USB_RPS_STATE") || return 1
    fi
    [ -d "$USB_RPS_STATE" ] && [ ! -L "$USB_RPS_STATE" ] || return 0
    command -v flock >/dev/null 2>&1 || return 0
    umask 077
    exec 9> "$USB_RPS_STATE/lock" || return 1
    case "$1" in
        stop)
            flock 9 || return 1
            rm -f "$USB_RPS_STATE/active" || return 1 ;;
        *)
            flock -n 9 || return 0
            [ ! -e "$USB_RPS_SUPERVISOR_DISABLED" ] || return 0
            if [ "$1" = start ]; then
                : > "$USB_RPS_STATE/active" || return 1
            fi
            [ -f "$USB_RPS_STATE/active" ] || return 0 ;;
    esac
    if [ "$1" = stop ] || [ -e "$USB_RPS_OPT_OUT" ] || ! usb_rps_supported; then
        usb_rps_finish_pending || true
        usb_rps_reconcile restore
        return
    fi
    usb_rps_finish_pending || return 1
    usb_rps_reconcile prune
    wanted=$(usb_rps_online_mask) || return 0
    usb_rps_apply "$wanted"
)
