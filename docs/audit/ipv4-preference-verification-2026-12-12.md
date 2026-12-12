# Проверка общего IPv4-предпочтения (p06s)

Общий фикс добавлен в `main`: `R2O_IPV4_PREFERENCE=1` заставляет ранний TCP-preflight отбрасывать IPv6 SYN, если для имени уже наблюдался A-ответ. Режим выключен по умолчанию. На стенде он собран и развёртывался, но сам drop не был доказан: у ПК и роутера нет глобального IPv6-маршрута (только ULA/fe80). Поэтому ниже — что проверить на устройствах.

## Что уже подтверждено

- OpenWrt, p06r + `dnsproxy.global.ipv6_disabled=1`: холодная серия 3× — все ресурсы 3/3, включая Instagram, Facebook, Rutracker и DPI-CHECKER; post-restart — все 200.
- `ntc.party` и `ru-board` исключены из текущей приёмки по решению пользователя (внешняя DNS/TLS-политика).
- Discord UI — 3/3; voice/stream требует авторизованной сессии.

## OpenWrt: проверить p06s отдельно от DNS-фильтра

1. Собрать/развернуть p06s controller, datapath и `router/S99r2o` из `main`.
2. В `/opt/r2o/config` поставить `R2O_IPV4_PREFERENCE=1`.
3. Отключить DNS-фильтр, иначе drop не проверится: `uci set dnsproxy.global.ipv6_disabled=0; uci commit dnsproxy; /etc/init.d/dnsproxy restart`.
4. Перезапустить R2O.
5. Убедиться, что DNS снова отдаёт AAAA:
   - `nslookup -type=AAAA www.instagram.com` — должен быть AAAA;
   - `nslookup -type=A www.instagram.com` — должен быть A.
6. Открыть Instagram/Facebook в чистой сессии. В журнале контроллера должна появиться строка:
   `ранний TCP-preflight ... A-ответ есть, IPv6 SYN отброшен по предпочтению IPv4`.
   В журнале datapath — `early SYN ... host="www.instagram.com"` для IPv6-адреса.
7. Очистить каталог один раз и выполнить 3× матрицу. Проверить, что drop-строки есть для IPv6-целей, а ресурсы проходят 2/3 или 3/3.
8. Post-restart: повторить матрицу, drop-строки должны сохраняться.
9. Проверить IPv6-only имя (например, `test-ipv6.com` или известный IPv6-only хост): если A-ответа нет, preflight не должен отбрасывать SYN; IPv6-путь не должен ломаться.
10. Проверить обычный IPv4-only сайт: поведение не должно измениться.

## Keenetic: обязательная полевая проверка

1. Нужен KN-1910/KN-3810 с KeeneticOS 4.x/5.x и Entware.
2. Развернуть p06s controller, datapath и `router/S99r2o`; поставить `R2O_IPV4_PREFERENCE=1`.
3. Проверить DNS-стек NDM:
   - `nslookup -type=AAAA www.instagram.com` — есть ли AAAA;
   - если NDM отдаёт только A, зафиксировать это как отдельный результат;
   - если NDM отдаёт AAAA, проверить, доходит ли IPv6 SYN до R2O и появляется ли drop-строка.
4. Открыть Instagram/Facebook в чистой сессии; проверить, что вход загружается, а не только TCP/TLS.
5. Проверить IPv6-only хост: он не должен быть сломан флагом.
6. Очистить каталог один раз, выполнить 3× матрицу и post-restart; записать результаты, CPU/RAM и размеры бинарников.
7. Если NDM не подавляет AAAA и клиент с глобальным IPv6 не присылает SYN, общий фикс на Keenetic не подтверждён — нужен R2O-собственный DNS-фильтр или `dnsproxy` из Entware с `--ipv6-disabled`.

## Discord

Нужна ваша авторизованная сессия: Discord UI, голосовой канал и стрим на p06s. Автоматическая матрица даёт `auth_required`; UI проверяется отдельно.

## Откат

- `R2O_IPV4_PREFERENCE=0` в `/opt/r2o/config`, перезапуск R2O.
- На OpenWrt вернуть `dnsproxy.global.ipv6_disabled=1`, если нужен проверенный DNS-фильтр.
- Проверенный бинарник p06r и его SHA-256: `55865238…` (controller), `88194847…` (datapath).

## Что считать успехом

- На обеих платформах Instagram/Facebook открываются в браузере при наличии только A-пути.
- IPv6-only ресурсы не ломаются.
- В журнале есть подтверждённый drop IPv6 SYN, а не просто удачный Happy Eyeballs.
- 3× матрица и post-restart проходят по правилу 2/3, без новых внешних ошибок.
