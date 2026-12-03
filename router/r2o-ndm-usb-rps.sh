#!/bin/sh
# События NDM после поднятия WAN или готовности уровня интерфейса.
case "${1:-}:${layer:-}:${level:-}" in
    start:*:*|hook:link:running|hook:ipv4:running|hook:ipv6:running) ;;
    *) exit 0 ;;
esac
init=${R2O_INIT:-/opt/etc/init.d/S99r2o}
[ -x "$init" ] || exit 0
exec "$init" usb-rps-refresh
