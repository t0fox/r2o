#!/bin/sh
set -eu

if [ -d /opt/bin ]; then
    # Команды Entware нужны и при частичном удалении, когда opkg уже отсутствует.
    export PATH="${PATH:-/usr/sbin:/usr/bin:/sbin:/bin}:/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin"
fi
ROOT=${R2O_DIR:-/opt/r2o}
INIT_DIR=${R2O_INIT_DIR:-/opt/etc/init.d}
OPENWRT_INIT_DIR=${R2O_OPENWRT_INIT_DIR:-/etc/init.d}
RUNTIME_DIR=${R2O_RUNTIME_DIR:-/tmp/r2o}
NDM_DIR=${R2O_NDM_DIR:-/opt/etc/ndm/netfilter.d}
YES=0

usage() {
    echo "использование: $0 [--root КАТАЛОГ] [--init-dir КАТАЛОГ] [--openwrt-init-dir КАТАЛОГ] [--yes]" >&2
}

fail() {
    echo "r2o uninstall: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --root|--init-dir|--openwrt-init-dir)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            case "$1" in
                --root) ROOT=$2 ;;
                --init-dir) INIT_DIR=$2 ;;
                --openwrt-init-dir) OPENWRT_INIT_DIR=$2 ;;
            esac
            shift 2
            ;;
        --yes) YES=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
done

case "$ROOT" in
    /*/r2o) ;;
    *) fail 'каталог установки должен быть отдельным абсолютным каталогом r2o' ;;
esac
case "$ROOT" in */../*|*/./*) fail 'небезопасный каталог установки' ;; esac

# BEGIN UNINSTALL INTEGRATION
# Сгенерирован из router/uninstall.sh и router/integration.sh.
# Общая проверка файлов интеграции для установки и удаления.

integration_exists() {
    [ -e "$1" ] || [ -L "$1" ]
}

# BEGIN OWNERSHIP CHECKS
integration_owned_path() (
    [ ! -L "$1" ] || return 1
    case "$2" in
        d) [ -d "$1" ] || return 1 ;;
        -) [ -f "$1" ] || return 1 ;;
        *) return 1 ;;
    esac
    # Штатный OpenWrt не включает stat. У ls -ldn нужны только права, число ссылок и UID.
    integration_metadata=$(LC_ALL=C ls -ldn -- "$1") || return 1
    read -r integration_mode integration_links integration_uid _ <<EOF
$integration_metadata
EOF
    [ "$integration_uid" = "$(id -u)" ] || return 1
    case "$integration_mode" in "$2"????-??-?*) ;; *) return 1 ;; esac
    [ "$2" = d ] || [ "$integration_links" = 1 ]
)

integration_regular() { integration_owned_path "$1" -; }
integration_directory() { integration_owned_path "$1" d; }

# Снимает запись для группы и остальных у принадлежащего пользователю каталога
# интеграции, после чего повторяет строгую проверку. На OpenWrt штатные /etc и
# /etc/init.d имеют режим 0775, поэтому установщик не должен из-за них падать.
integration_prepare_directory() (
    integration_dir=$1
    integration_directory "$integration_dir" && return 0
    [ ! -L "$integration_dir" ] && [ -d "$integration_dir" ] || return 1
    integration_metadata=$(LC_ALL=C ls -ldn -- "$integration_dir") || return 1
    read -r integration_mode _ integration_uid _ <<EOF
$integration_metadata
EOF
    case "$integration_mode" in d*) ;; *) return 1 ;; esac
    [ "$integration_uid" = "$(id -u)" ] || return 1
    chmod go-w "$integration_dir" || return 1
    integration_directory "$integration_dir"
)

integration_same_file() (
    if integration_identity=$(stat -Lc '%d:%i' "$1" 2>/dev/null) &&
        integration_other_identity=$(stat -Lc '%d:%i' "$2" 2>/dev/null); then
        [ -n "$integration_identity" ] && [ "$integration_identity" = "$integration_other_identity" ]
    else
        # BusyBox OpenWrt сравнивает устройство и inode через test -ef.
        # shellcheck disable=SC3013
        [ "$1" -ef "$2" ] 2>/dev/null
    fi
)
# END OWNERSHIP CHECKS

# BEGIN INSTALL HELPERS
integration_activate_bundle() {
    if [ -n "${R2O_INSTALL_SIGNED_ARCHIVE:-}" ]; then
        "$1" install-archive --root "$ROOT" --architecture "$ARCH" \
            --archive "$R2O_INSTALL_SIGNED_ARCHIVE" \
            --manifest "$R2O_INSTALL_VERIFICATION_DIR/latest.json" \
            --signature "$R2O_INSTALL_VERIFICATION_DIR/latest.json.sig" \
            --public-key "$R2O_INSTALL_VERIFICATION_DIR/release-public.pem"
    else
        "$@"
    fi
}

integration_wait_install_health() (
    health_output=
    for _ in 1 2 3 4 5; do
        if health_output=$("$1" update-health 2>&1); then
            [ -z "$health_output" ] || printf '%s\n' "$health_output" >&2
            return 0
        fi
        sleep 1
    done
    if health_output=$("$1" update-health 2>&1); then
        [ -z "$health_output" ] || printf '%s\n' "$health_output" >&2
        return 0
    fi
    [ -z "$health_output" ] || printf '%s\n' "$health_output" >&2
    echo 'r2o: службы или HTTP API панели не подтвердили готовность' >&2
    return 1
)
# END INSTALL HELPERS

integration_digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        integration_sum=$(sha256sum "$1") || return 1
        printf '%s\n' "${integration_sum%% *}"
    elif command -v openssl >/dev/null 2>&1; then
        integration_sum=$(openssl dgst -sha256 "$1") || return 1
        printf '%s\n' "${integration_sum##* }"
    else
        return 1
    fi
}

integration_official_digest() {
    # Байты из опубликованных пакетов формата 2 до 0818660 включительно.
    case "$1:$2" in
        S99r2o.shim:21d6f584805a352857cd841cc478b5b4ab835620dff4fb9e3d1d766398c839f4|\
        001-r2o.sh:9a61d716518112a9a5e723a90b986924011f1e1a9649b124de4e0c7cc36c7156|\
        r2o-firewall-fw3-include.sh:c82ac2b6dbf373fe1e99796c5b73039cc37c8d62629e6da300c06dafe5c0cfa2|\
        openwrt-init:7308cecbe97b0753c885edb7fc69950b112eaf22e56338021b10bcb353a01e1b|\
        openwrt-init:ae91555c8cada9c3b8768210bdef5a311f9349ada3961e9736c4711b4ab512a8)
            return 0 ;;
        *) return 1 ;;
    esac
}

integration_matches() (
    integration_target=$1
    integration_name=$2
    integration_source=${3:-}
    integration_regular "$integration_target" || return 1
    if [ -n "$integration_source" ] && integration_regular "$integration_source" \
        && cmp -s "$integration_target" "$integration_source"; then
        return 0
    fi
    if integration_directory "$ROOT/releases"; then
        for integration_release in "$ROOT"/releases/*; do
            integration_directory "$integration_release" &&
                integration_directory "$integration_release/router" &&
                integration_regular "$integration_release/release-id" &&
                [ "$(cat "$integration_release/release-id")" = "${integration_release##*/}" ] &&
                integration_regular "$integration_release/router/$integration_name" || continue
            cmp -s "$integration_target" "$integration_release/router/$integration_name" && return 0
        done
    fi
    integration_hash=$(integration_digest "$integration_target") || return 1
    integration_official_digest "$integration_name" "$integration_hash" && return 0
    integration_directory "$ROOT/.integration" &&
        integration_regular "$ROOT/.integration/$integration_name.sha256" &&
        [ "$(cat "$ROOT/.integration/$integration_name.sha256")" = "$integration_hash" ]
)

integration_replace() (
    integration_from=$1
    integration_to=$2
    integration_directory "${integration_to%/*}" || return 1
    if integration_exists "$integration_to"; then
        integration_regular "$integration_to" || return 1
    fi
    integration_tmp=$(mktemp "${integration_to%/*}/.r2o-integration.XXXXXX") || return 1
    trap 'rm -f "$integration_tmp"' EXIT
    cp -p "$integration_from" "$integration_tmp" &&
        sync -f "$integration_tmp" &&
        mv -fT "$integration_tmp" "$integration_to" &&
        sync -f "${integration_to%/*}"
)

integration_record() (
    integration_hash=$(integration_digest "$1") || return 1
    integration_tmp=$(mktemp "$ROOT/.integration/.sha256.XXXXXX") || return 1
    trap 'rm -f "$integration_tmp"' EXIT
    printf '%s\n' "$integration_hash" > "$integration_tmp" &&
        integration_replace "$integration_tmp" "$ROOT/.integration/$2.sha256"
)

integration_save_recovery() (
    integration_router=$1
    integration_builds=${2:-}
    integration_arch=${3:-}
    if ! integration_exists "$ROOT/.integration"; then
        (umask 077; mkdir "$ROOT/.integration") || return 1
    fi
    integration_directory "$ROOT/.integration" || return 1
    for integration_name in uninstall.sh integration.sh S99r2o r2o-firewall.sh \
        r2o-tg-firewall.sh r2o-ppe-deoffload.sh r2o-remove-legacy-rt.sh \
        r2o-openwrt-usb-rps.sh r2o-ndm-usb-rps.sh; do
        integration_source=$integration_router/$integration_name
        integration_saved=$ROOT/.integration/$integration_name
        integration_regular "$integration_source" || continue
        if integration_regular "$integration_saved" && cmp -s "$integration_source" "$integration_saved"; then
            continue
        fi
        integration_replace "$integration_source" "$integration_saved" || return 1
    done
    [ -n "$integration_builds" ] && [ -n "$integration_arch" ] || return 0
    integration_directory "$integration_builds" || return 1
    integration_pin=
    for integration_component in r2o-datapath r2o-telegram; do
        integration_source=$integration_builds/$integration_component-linux-$integration_arch
        integration_saved=$ROOT/.integration/$integration_component
        [ -f "$integration_source" ] && [ -x "$integration_source" ] && [ ! -L "$integration_source" ] || continue
        if integration_exists "$integration_saved"; then
            [ -f "$integration_saved" ] && [ ! -L "$integration_saved" ] || return 1
            integration_same_file "$integration_saved" "$integration_source" && continue
        fi
        if [ -z "$integration_pin" ]; then
            integration_pin=$(mktemp -d "$ROOT/.integration/.pin.XXXXXX") || return 1
            trap 'rm -rf "$integration_pin"' EXIT
        fi
        # Никаких дополнительных копий ELF. Ссылка остаётся на том же разделе.
        ln "$integration_source" "$integration_pin/$integration_component" &&
            mv -fT "$integration_pin/$integration_component" "$integration_saved" &&
            sync -f "$ROOT/.integration" || return 1
    done
)

integration_destination() {
    case "$1" in
        S99r2o.shim) printf '%s\n' "$INIT_DIR/S99r2o" ;;
        r2o-firewall-fw3-include.sh) printf '%s\n' "$INIT_DIR/r2o-firewall-fw3-include.sh" ;;
        001-r2o.sh) printf '%s\n' "$NDM_DIR/001-r2o.sh" ;;
        openwrt-init) printf '%s\n' "$OPENWRT_INIT_DIR/r2o" ;;
        *) return 1 ;;
    esac
}

integration_restore() (
    integration_tx=$ROOT/.integration/pending
    integration_exists "$integration_tx" || return 0
    integration_directory "$ROOT/.integration" && integration_directory "$integration_tx" || return 1
    integration_regular "$integration_tx/pid" || return 1
    integration_pid=$(cat "$integration_tx/pid") || return 1
    case "$integration_pid" in ''|0|*[!0-9]*) return 1 ;; esac
    if [ "$integration_pid" != "$$" ] && kill -0 "$integration_pid" 2>/dev/null &&
        integration_regular "$integration_tx/start" &&
        integration_regular "$integration_tx/boot" &&
        [ "$(cat "$integration_tx/start")" = "$(integration_process_start "$integration_pid")" ] &&
        [ "$(cat "$integration_tx/boot")" = "$(cat /proc/sys/kernel/random/boot_id)" ]; then
        echo 'r2o: другая установка ещё обновляет файлы интеграции' >&2
        return 1
    fi
    if ! integration_regular "$integration_tx/committed"; then
        for integration_name in S99r2o.shim r2o-firewall-fw3-include.sh 001-r2o.sh openwrt-init; do
            integration_next=$integration_tx/$integration_name.new
            integration_exists "$integration_next" || continue
            integration_regular "$integration_next" &&
                integration_regular "$integration_tx/$integration_name.path" || return 1
            integration_target=$(integration_destination "$integration_name") || return 1
            [ "$integration_target" = "$(cat "$integration_tx/$integration_name.path")" ] &&
                integration_directory "${integration_target%/*}" || return 1
            integration_old=$integration_tx/$integration_name.old
            if integration_exists "$integration_old"; then
                integration_regular "$integration_old" || return 1
                if integration_regular "$integration_target" && cmp -s "$integration_old" "$integration_target"; then
                    :
                else
                    integration_regular "$integration_target" &&
                        cmp -s "$integration_next" "$integration_target" &&
                        integration_replace "$integration_old" "$integration_target" || return 1
                fi
            elif integration_exists "$integration_target"; then
                integration_regular "$integration_target" &&
                    cmp -s "$integration_next" "$integration_target" || return 1
                rm -f "$integration_target" && sync -f "${integration_target%/*}" || return 1
            fi
            if [ "$integration_name" = openwrt-init ]; then
                integration_restore_rc_links "$integration_target" "$integration_tx" || return 1
            fi
        done
    fi
    rm -rf "$integration_tx" && sync -f "$ROOT/.integration"
)

integration_remove_rc_links() (
    integration_target=$1
    integration_rc=${R2O_OPENWRT_RC_DIR:-/etc/rc.d}
    integration_exists "$integration_rc" || return 0
    integration_directory "$integration_rc" || return 1
    for integration_link in "$integration_rc"/[SK][0-9][0-9]r2o; do
        if integration_rc_link_matches "$integration_link" "$integration_target"; then
            rm -f "$integration_link" || return 1
        fi
    done
)

integration_rc_link_matches() (
    [ -L "$1" ] || return 1
    integration_link_target=$(readlink "$1") || return 1
    [ "$integration_link_target" = "$2" ] ||
        { [ "$integration_link_target" = ../init.d/r2o ] && integration_same_file "${1%/*}/../init.d" "${2%/*}"; }
)

integration_check_rc_links() (
    integration_target=$1
    integration_stage=${2:-}
    integration_rc=${R2O_OPENWRT_RC_DIR:-/etc/rc.d}
    integration_exists "$integration_rc" || return 0
    integration_directory "$integration_rc" || return 1
    for integration_name in S99r2o K10r2o; do
        integration_link=$integration_rc/$integration_name
        integration_exists "$integration_link" || continue
        if ! integration_rc_link_matches "$integration_link" "$integration_target"; then
            echo "чужая запись автозапуска сохранена: $integration_link" >&2
            return 1
        fi
        [ -z "$integration_stage" ] || touch "$integration_stage/$integration_name.present" || return 1
    done
)

integration_restore_rc_links() (
    integration_target=$1
    integration_stage=$2
    integration_rc=${R2O_OPENWRT_RC_DIR:-/etc/rc.d}
    integration_exists "$integration_rc" || return 0
    integration_directory "$integration_rc" || return 1
    for integration_name in S99r2o K10r2o; do
        [ ! -e "$integration_stage/$integration_name.present" ] || continue
        integration_link=$integration_rc/$integration_name
        if integration_rc_link_matches "$integration_link" "$integration_target"; then
            rm -f "$integration_link" || return 1
        fi
    done
)

integration_pid_identity() (
    integration_pid=$1
    integration_kind=$2
    case "$integration_pid" in ''|0|1|*[!0-9]*) return 1 ;; esac
    integration_proc=/proc/$integration_pid
    integration_exe=$(readlink "$integration_proc/exe") || return 1
    integration_exe=${integration_exe%" (deleted)"}
    case "$integration_kind" in
        r2o-firewall-watchdog.sh|r2o-telegram-watchdog.sh|r2o-log-maintenance.sh)
            case "${integration_exe##*/}" in ash|bash|busybox|dash|sh) ;; *) return 1 ;; esac
            integration_script=$(tr '\000' '\n' < "$integration_proc/cmdline" | sed -n '2p')
            case "$integration_script" in
                "$ROOT"/releases/*/router/"$integration_kind") ;;
                *) return 1 ;;
            esac
            integration_release=${integration_script#"$ROOT/releases/"}
            integration_release=${integration_release%/router/"$integration_kind"}
            ;;
        *)
            case "$integration_exe" in
                "$ROOT"/releases/*/builds/"$integration_kind"-linux-*) ;;
                *) return 1 ;;
            esac
            integration_release=${integration_exe#"$ROOT/releases/"}
            integration_release=${integration_release%%/*}
            integration_arch=${integration_exe##*/"$integration_kind"-linux-}
            case "$integration_arch" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
            [ "$integration_exe" = "$ROOT/releases/$integration_release/builds/$integration_kind-linux-$integration_arch" ] || return 1
            if integration_exists "$integration_exe"; then
                [ -f "$integration_exe" ] && [ ! -L "$integration_exe" ] &&
                    integration_same_file "$integration_proc/exe" "$integration_exe" || return 1
            fi
            ;;
    esac
    case "$integration_release" in ''|.|..|*[!A-Za-z0-9._-]*) return 1 ;; esac
    integration_process_start "$integration_pid"
)

integration_process_start() {
    # Признак поколения PID проверяется повторно перед каждым сигналом.
    sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null |
        awk '$1 != "Z" && $20 ~ /^[0-9]+$/ { print $20; found=1 } END { exit !found }'
}

integration_stop_pid() (
    integration_pid=$1
    integration_kind=$2
    integration_stamp=$(integration_pid_identity "$integration_pid" "$integration_kind") || return 0
    [ -n "$integration_stamp" ] || return 0
    if [ "$(integration_pid_identity "$integration_pid" "$integration_kind")" = "$integration_stamp" ]; then
        kill -TERM "$integration_pid" 2>/dev/null || true
    fi
    integration_wait=0
    while [ "$(integration_pid_identity "$integration_pid" "$integration_kind")" = "$integration_stamp" ] &&
        [ "$integration_wait" -lt 5 ]; do
        sleep 1
        integration_wait=$((integration_wait + 1))
    done
    if [ "$(integration_pid_identity "$integration_pid" "$integration_kind")" = "$integration_stamp" ]; then
        kill -KILL "$integration_pid" 2>/dev/null || true
        sleep 1
    fi
    [ "$(integration_pid_identity "$integration_pid" "$integration_kind")" != "$integration_stamp" ]
)

integration_stop_pids() (
    integration_result=0
    if integration_exists "$ROOT/run"; then
        integration_directory "$ROOT/run" || return 1
    fi
    for integration_pidfile in "$ROOT"/run/*.pid; do
        integration_regular "$integration_pidfile" || continue
        case "${integration_pidfile##*/}" in
            r2o-datapath[46].pid|r2o-datapath.pid) integration_kind=r2o-datapath ;;
            r2o-controller[46].pid|r2o-controller.pid) integration_kind=r2o-controller ;;
            r2o-panel.pid) integration_kind=r2o-panel ;;
            r2o-telegram.pid|meta-dns-scheduler.pid) integration_kind=r2o-telegram ;;
            update-scheduler.pid|boot-supervisor.pid) integration_kind=r2o-manager ;;
            r2o-firewall-watchdog.pid|r2o-telegram-watchdog.pid|r2o-log-maintenance.pid)
                integration_kind=${integration_pidfile##*/}
                integration_kind=${integration_kind%.pid}.sh ;;
            *) continue ;;
        esac
        integration_pid=$(cat "$integration_pidfile") || continue
        integration_stop_pid "$integration_pid" "$integration_kind" || integration_result=1
    done
    # Адаптер мог удалить потерявший актуальность PID-файл до остановки процесса.
    for integration_link in /proc/[0-9]*/exe; do
        [ -L "$integration_link" ] || continue
        integration_exe=$(readlink "$integration_link" 2>/dev/null) || continue
        integration_pid=${integration_link#/proc/}
        integration_pid=${integration_pid%/exe}
        case "$integration_exe" in
            "$ROOT"/releases/*/builds/*-linux-*)
                integration_kind=${integration_exe##*/}
                integration_kind=${integration_kind%%-linux-*}
                case "$integration_kind" in
                    r2o-controller|r2o-datapath|r2o-manager|r2o-panel|r2o-telegram) ;;
                    *) continue ;;
                esac
                ;;
            */ash|*/bash|*/busybox|*/dash|*/sh)
                integration_script=$(tr '\000' '\n' < "/proc/$integration_pid/cmdline" 2>/dev/null | sed -n '2p')
                integration_kind=${integration_script##*/}
                case "$integration_kind" in
                    r2o-firewall-watchdog.sh|r2o-telegram-watchdog.sh|r2o-log-maintenance.sh) ;;
                    *) continue ;;
                esac
                ;;
            *) continue ;;
        esac
        integration_stop_pid "$integration_pid" "$integration_kind" || integration_result=1
    done
    return "$integration_result"
)
# END UNINSTALL INTEGRATION

OPENWRT_SERVICE=$OPENWRT_INIT_DIR/r2o
INIT_SCRIPT=$INIT_DIR/S99r2o
ACTIVE_DIR=
PRESERVED=0

owned() {
    integration_directory "${1%/*}" &&
        integration_matches "$1" "$2" "${ACTIVE_DIR:+$ACTIVE_DIR/$2}"
}

detach_openwrt() {
    "$OPENWRT_SERVICE" detach && return 0
    # Ранний официальный init при отсутствии экземпляра возвращал ошибку.
    services=$(ubus call service list '{"name":"r2o"}') || return 1
    [ -n "$services" ] && command -v jsonfilter >/dev/null 2>&1 &&
        [ -z "$(printf '%s\n' "$services" | jsonfilter -e '@.r2o')" ]
}

confirm_uninstall() {
    [ "$YES" -ne 1 ] || return 0
    printf 'Остановить R2O и удалить %s, включая config, каталог решений и журналы? [y/N] ' "$ROOT" >&2
    if [ -t 0 ]; then
        IFS= read -r answer || exit 1
    elif ( : </dev/tty ) 2>/dev/null; then
        IFS= read -r answer </dev/tty || exit 1
    else
        fail 'для удаления без терминала укажите --yes'
    fi
    case "$answer" in y|Y|yes|YES) ;; *) echo 'удаление отменено' >&2; exit 1 ;; esac
}

remove_integration_files() {
    for name in openwrt-init 001-r2o.sh r2o-firewall-fw3-include.sh S99r2o.shim; do
        destination=$(integration_destination "$name")
        integration_exists "$destination" || continue
        if owned "$destination" "$name"; then
            if [ "$name" = openwrt-init ]; then
                integration_remove_rc_links "$destination" || fail 'не удалось снять ссылки автозапуска OpenWrt'
            fi
            rm -f "$destination" && sync -f "${destination%/*}" ||
                fail "не удалось удалить файл интеграции: $destination"
        else
            echo "r2o uninstall: изменённый или сторонний файл сохранён: $destination" >&2
            PRESERVED=1
        fi
    done
}

remove_owned_temporaries() {
    for directory in "$INIT_DIR" "$OPENWRT_INIT_DIR" "$NDM_DIR" "$ROOT"; do
        integration_exists "$directory" || continue
        integration_directory "$directory" || continue
        for temporary in "$directory"/.r2o-integration.*; do
            integration_regular "$temporary" || continue
            rm -f "$temporary" || fail "не удалось удалить временный файл: $temporary"
        done
    done
    ndm_root=${NDM_DIR%/*}
    if integration_exists "$ndm_root" && integration_directory "$ndm_root"; then
        for temporary in "$ndm_root"/.r2o-usb-rps.*; do
            integration_regular "$temporary" || continue
            rm -f "$temporary" || fail "не удалось удалить временный файл: $temporary"
        done
    fi
    hosts_dir=${R2O_HOSTS_DIR:-/tmp/hosts}
    if integration_exists "$hosts_dir" && integration_directory "$hosts_dir"; then
        for temporary in "$hosts_dir"/.r2o-meta.*; do
            integration_regular "$temporary" || continue
            rm -f "$temporary" || fail "не удалось удалить временный файл: $temporary"
        done
    fi
    staging_parent=${ROOT%/*}
    [ -n "$staging_parent" ] || staging_parent=/
    if integration_exists "$staging_parent" && integration_directory "$staging_parent"; then
        for staging in "$staging_parent"/.r2o-install.*; do
            integration_directory "$staging" || continue
            [ "$staging" != "${R2O_ACTIVE_INSTALL_STAGING:-}" ] || continue
            rm -rf "$staging" || fail "не удалось удалить временный каталог: $staging"
        done
    fi
}

remove_early_runtime() {
    case "$RUNTIME_DIR" in
        /*/r2o|/*/r2o-runtime) ;;
        *) return 0 ;;
    esac
    integration_exists "$RUNTIME_DIR" || return 0
    integration_directory "$RUNTIME_DIR" || return 0
    rm -rf "$RUNTIME_DIR" || fail 'не удалось удалить временное состояние'
}

if ! integration_exists "$ROOT"; then
    # Старые деинсталляторы могли удалить каталог и оставить официальный init или hook.
    if [ "$ROOT" = /opt/r2o ]; then
        for name in openwrt-init 001-r2o.sh r2o-firewall-fw3-include.sh S99r2o.shim; do
            if owned "$(integration_destination "$name")" "$name"; then
                confirm_uninstall
                if owned "$OPENWRT_SERVICE" openwrt-init; then
                    detach_openwrt || fail 'не удалось снять службу R2O из procd'
                fi
                remove_integration_files
                remove_owned_temporaries
                remove_early_runtime
                echo 'Оставшиеся официальные файлы интеграции R2O удалены'
                exit 0
            fi
        done
    fi
    remove_owned_temporaries
    remove_early_runtime
    echo "Каталог установки R2O уже отсутствует: $ROOT"
    exit 0
fi

integration_directory "$ROOT" || fail 'небезопасный каталог установки'
if integration_exists "$ROOT/releases"; then
    integration_directory "$ROOT/releases" || fail 'небезопасный каталог выпусков'
fi
if integration_exists "$ROOT/.integration"; then
    integration_directory "$ROOT/.integration" || fail 'небезопасный каталог файлов интеграции'
fi

ACTIVE=
if integration_exists "$ROOT/release-slots"; then
    integration_regular "$ROOT/release-slots" &&
        [ "$(sed -n '1p' "$ROOT/release-slots")" = R2O-RELEASE-SLOTS-1 ] ||
        fail 'файл активного выпуска повреждён'
    ACTIVE=$(sed -n '2p' "$ROOT/release-slots")
    case "$ACTIVE" in ''|.|..|*[!A-Za-z0-9._-]*) fail 'идентификатор активного выпуска повреждён' ;; esac
elif ! integration_regular "$ROOT/.integration/uninstall.sh"; then
    fail 'нет подтверждения принадлежности каталога R2O'
fi

case "$RUNTIME_DIR" in
    /*/r2o|/*/r2o-runtime) ;;
    *) fail 'runtime-каталог должен быть отдельной папкой r2o' ;;
esac
case "$RUNTIME_DIR" in */../*|*/./*) fail 'небезопасный runtime-каталог' ;; esac
if integration_exists "$RUNTIME_DIR"; then
    integration_directory "$RUNTIME_DIR" || fail 'runtime-путь небезопасен'
    runtime_real=$(CDPATH='' cd -P -- "$RUNTIME_DIR" && pwd) || fail 'не удалось проверить runtime-путь'
    root_real=$(CDPATH='' cd -P -- "$ROOT" && pwd) || fail 'не удалось проверить каталог установки'
    case "$root_real/" in "$runtime_real/"*) fail 'runtime-каталог содержит установку R2O' ;; esac
fi

confirm_uninstall

integration_restore || fail 'не удалось восстановить прерванную запись интеграции'
if integration_exists "$ROOT/state/update-pending.json"; then
    "$ROOT/r2o-manager" update-recover --root "$ROOT" ||
        fail 'не удалось восстановить прерванное обновление'
    ACTIVE=$(sed -n '2p' "$ROOT/release-slots")
    case "$ACTIVE" in ''|.|..|*[!A-Za-z0-9._-]*) fail 'идентификатор активного выпуска повреждён' ;; esac
fi

RESCUE_DIR=$ROOT/.integration
STOP_MARKER=$RESCUE_DIR/stopped
if ! integration_exists "$RESCUE_DIR"; then
    (umask 077; mkdir "$RESCUE_DIR") || fail 'не удалось подготовить запись очистки'
fi
if integration_exists "$STOP_MARKER"; then
    integration_regular "$STOP_MARKER" &&
        [ "$(cat "$STOP_MARKER")" = R2O-INTEGRATION-STOPPED-1 ] || fail 'запись очистки повреждена'
fi

if [ -n "$ACTIVE" ] && integration_directory "$ROOT/releases/$ACTIVE" &&
    integration_directory "$ROOT/releases/$ACTIVE/router"; then
    ACTIVE_DIR=$ROOT/releases/$ACTIVE/router
fi

if ! integration_regular "$STOP_MARKER"; then
    if integration_exists "$ROOT/modules/warp"; then
        "$ROOT/r2o-manager" warp-remove --root "$ROOT" >/dev/null ||
            fail 'не удалось остановить WARP и удалить его состояние; установка сохранена'
    fi
    if owned "$OPENWRT_SERVICE" openwrt-init; then
        detach_openwrt || fail 'не удалось снять службу R2O из procd'
    fi

    MIGRATION=
    if [ -n "$ACTIVE_DIR" ] && integration_regular "$ACTIVE_DIR/r2o-remove-legacy-rt.sh"; then
        MIGRATION=$ACTIVE_DIR/r2o-remove-legacy-rt.sh
    elif integration_regular "$RESCUE_DIR/r2o-remove-legacy-rt.sh"; then
        MIGRATION=$RESCUE_DIR/r2o-remove-legacy-rt.sh
    fi
    if [ -n "$MIGRATION" ]; then
        R2O_DIR=$ROOT R2O_CONFIG=${R2O_CONFIG:-$ROOT/config} "$MIGRATION" ||
            fail 'очистка DNS RuTracker не завершена; установка и журнал сохранены'
    elif integration_exists "$ROOT/state/rt-dns"; then
        fail 'нет средства очистки DNS RuTracker; установка и журнал сохранены'
    fi

    if [ -n "$ACTIVE_DIR" ] && integration_regular "$ACTIVE_DIR/S99r2o"; then
        STOP_ACTION=stop
        if integration_regular "$ACTIVE_DIR/integration.sh"; then STOP_ACTION=uninstall-stop; fi
        R2O_DIR=$ROOT R2O_INIT=$INIT_SCRIPT "$ACTIVE_DIR/S99r2o" "$STOP_ACTION" ||
            fail 'служба или правила R2O не очищены; установка сохранена для повтора'
        if [ "$STOP_ACTION" = stop ] && integration_exists "$ROOT/state/meta-protection.enabled"; then
            R2O_DIR=$ROOT "$ACTIVE_DIR/S99r2o" meta-dns-remove ||
                fail 'Meta DNS не очищен; установка сохранена для повтора'
        fi
    elif integration_regular "$RESCUE_DIR/S99r2o" &&
        [ -x "$RESCUE_DIR/r2o-datapath" ] && [ ! -L "$RESCUE_DIR/r2o-datapath" ] &&
        [ -x "$RESCUE_DIR/r2o-telegram" ] && [ ! -L "$RESCUE_DIR/r2o-telegram" ]; then
        R2O_DIR=$ROOT R2O_INIT=$INIT_SCRIPT R2O_DATAPATH_BIN=$RESCUE_DIR/r2o-datapath \
            R2O_UNINSTALL_TELEGRAM=$RESCUE_DIR/r2o-telegram "$RESCUE_DIR/S99r2o" uninstall-stop ||
            fail 'аварийная очистка не завершена; установка сохранена для повтора'
    else
        if integration_exists "$ROOT/config" || integration_exists "$ROOT/state/meta-protection.enabled"; then
            fail 'нет рабочего адаптера для проверки firewall и DNS; установка сохранена'
        fi
    fi
    integration_stop_pids || fail 'процессы R2O ещё работают; установка сохранена'
    stop_tmp=$(mktemp "$RESCUE_DIR/.stopped.XXXXXX") || fail 'не удалось подготовить запись остановки'
    printf '%s\n' R2O-INTEGRATION-STOPPED-1 > "$stop_tmp" &&
        integration_replace "$stop_tmp" "$STOP_MARKER" ||
        fail 'не удалось зафиксировать завершение остановки'
    rm -f "$stop_tmp"
fi

remove_integration_files
remove_owned_temporaries

[ ! -d "$RUNTIME_DIR" ] || rm -rf "$RUNTIME_DIR" || fail 'не удалось удалить временное состояние'
INTEGRATION_CREATED_DIRS=
if integration_regular "$ROOT/.integration-created-dirs"; then
    INTEGRATION_CREATED_DIRS=$(cat "$ROOT/.integration-created-dirs") ||
        fail 'не удалось прочитать список созданных каталогов интеграции'
fi
for integration_temporary in /tmp/r2o-lists-update-last-attempt \
    /tmp/r2o-instagram-dns-last-attempt; do
    integration_regular "$integration_temporary" || continue
    rm -f "$integration_temporary" || fail "не удалось удалить временный файл: $integration_temporary"
done
# Сведения о принадлежности и завершённой остановке удаляются последними.
for item in "$ROOT"/* "$ROOT"/.[!.]* "$ROOT"/..?*; do
    integration_exists "$item" || continue
    case "$item" in "$ROOT/release-slots"|"$RESCUE_DIR") continue ;; esac
    rm -rf "$item" || fail "не удалось удалить $item"
done
rm -rf "$RESCUE_DIR" && rm -f "$ROOT/release-slots" && rmdir "$ROOT" ||
    fail 'не удалось полностью удалить каталог установки'
if [ -n "$INTEGRATION_CREATED_DIRS" ]; then
    printf '%s\n' "$INTEGRATION_CREATED_DIRS" | while IFS= read -r integration_created_dir; do
        [ -n "$integration_created_dir" ] || continue
        case "$integration_created_dir" in
            /*) ;;
            *) continue ;;
        esac
        case "/$integration_created_dir/" in
            *'/../'*|*'/./'*) continue ;;
        esac
        [ "$integration_created_dir" != "/" ] || continue
        integration_directory "$integration_created_dir" || continue
        rmdir "$integration_created_dir" 2>/dev/null || true
    done
fi
# Установки до появления списка созданных каталогов: убираем пустую
# цепочку каталога автозапуска, чтобы после удаления не оставалось /opt.
case "$INIT_DIR" in
    */opt/etc/init.d)
        integration_created_dir=$INIT_DIR
        while [ -n "$integration_created_dir" ] && [ "$integration_created_dir" != "/" ] &&
            integration_directory "$integration_created_dir"; do
            rmdir "$integration_created_dir" 2>/dev/null || break
            integration_created_dir=${integration_created_dir%/*}
        done
        ;;
esac
if [ "$PRESERVED" = 1 ]; then
    echo "Подтверждённые компоненты R2O удалены из $ROOT. Изменённые и сторонние файлы сохранены."
else
    echo "R2O остановлен и удалён из $ROOT (включая конфигурацию, каталог решений и журналы)"
fi
