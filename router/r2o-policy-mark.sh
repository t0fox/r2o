#!/bin/sh
# Извлечение метки политики Keenetic из `ndmc show ip policy`.
# Идентификатор политики Keenetic имеет приоритет над уникальным описанием.

r2o_keenetic_policy_mark() {
    policy=$1
    command -v ndmc >/dev/null 2>&1 || return 0
    # Повторные старты и watchdog не должны открывать сессию NDM каждый раз.
    # Кеш принадлежит каталогу run с правами 0700; TTL ограничивает устаревание
    # после смены политики или перезагрузки.
    cache_dir=${R2O_RUN_DIR:-}
    cache_file=
    if [ -n "$cache_dir" ] && [ -d "$cache_dir" ]; then
        cache_file=$cache_dir/keenetic-policy.mark
    fi
    now=$(date +%s 2>/dev/null) || now=
    ttl=${R2O_KEENETIC_POLICY_TTL:-60}
    case "$ttl" in ''|*[!0-9]*) ttl=60 ;; esac
    if [ -n "$cache_file" ] && [ -n "$now" ] && [ -r "$cache_file" ]; then
        cached_policy=
        cached_at=
        cached_mark=
        { read -r cached_policy cached_at cached_mark; } <"$cache_file" 2>/dev/null || true
        case "$cached_at" in ''|*[!0-9]*) cached_at=0 ;; esac
        if [ "$cached_policy" = "$policy" ] && [ "$ttl" -gt 0 ] &&
            [ "$now" -ge "$cached_at" ] && [ $((now - cached_at)) -lt "$ttl" ]; then
            printf '%s\n' "$cached_mark"
            return 0
        fi
    fi
    if [ "${R2O_NDM_TRACE:-}" = 1 ]; then
        echo "r2o-ndmc: show ip policy" >&2
    fi
    policy_list=$(ndmc -c "show ip policy" 2>/dev/null) || return 0
    mark=$(printf '%s\n' "$policy_list" | tr -d '\033' | awk -v want="$policy" '
        /policy, name = / {
            line = $0; sub(/.*policy, name = /, "", line)
            name = line; sub(/,.*/, "", name)
            sub(/:[[:space:]]*$/, "", name); sub(/[[:space:]]+$/, "", name)
            desc = ""
            if (line ~ /description = /) {
                desc = line; sub(/.*description = /, "", desc)
                sub(/:[[:space:]]*$/, "", desc); sub(/[[:space:]]+$/, "", desc)
            }
            exact = (name == want)
            bydesc = (desc == want)
            next
        }
        /^[[:space:]]*mark:/ {
            if (exact) { id_count++; id_mark=$2 }
            if (bydesc) { desc_count++; desc_mark=$2 }
            exact=0; bydesc=0
        }
        END {
            if (id_count == 1) print id_mark
            else if (id_count == 0 && desc_count == 1) print desc_mark
        }')
    if [ -n "$cache_file" ] && [ -n "$now" ]; then
        cache_tmp=$cache_file.$$
        if (umask 077; printf '%s %s %s\n' "$policy" "$now" "$mark" >"$cache_tmp") 2>/dev/null; then
            mv -f "$cache_tmp" "$cache_file" 2>/dev/null || rm -f "$cache_tmp"
        else
            rm -f "$cache_tmp"
        fi
    fi
    printf '%s\n' "$mark"
}
