#!/bin/sh
# managed-by: R2O

case "${table:-}" in
    nat|mangle) ;;
    *) exit 0 ;;
esac

# NDM может вызвать hook несколько раз на одну транзакцию. Полный heal
# запускал бы Telegram reapply и создавал лишние процессы; ndm-heal
# обновляет USB RPS и передаёт событие datapath, который сам объединяет
# уведомления. Telegram firewall восстанавливает свой watchdog.
# heal оставлен совместимым входом для выпуска без ndm-heal.
init=${R2O_INIT:-/opt/etc/init.d/S99r2o}
"$init" ndm-heal 2>/dev/null || exec "$init" heal
