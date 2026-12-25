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
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
[ -f "$SCRIPT_DIR/integration.sh" ] && [ ! -L "$SCRIPT_DIR/integration.sh" ] ||
    fail 'нет средства проверки файлов интеграции'
# shellcheck source=router/integration.sh
. "$SCRIPT_DIR/integration.sh"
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
