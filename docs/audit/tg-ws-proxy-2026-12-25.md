# Аудит Telegram WS-прокси для R2O — 25.12.2026

Цель: максимальная скорость и стабильность Telegram-прокси R2O на всех клиентах — от ПК (Telegram Desktop) до Android, включая роутеры OpenWrt/ImmortalWrt и Keenetic/Entware.

Проверено по состоянию на 25.12.2026. Код R2O — рабочее дерево `E:\r2o\work\perf1` (ветка `stabilize/6`, `049406d`, соответствует `origin/main`). Внешние источники — GitHub API, release notes и исходники `valnesfjord/tg-ws-proxy-rs`, `Flowseal/tg-ws-proxy`, crates.io API.

## 1. Итог

1. Основной upstream для R2O — **`valnesfjord/tg-ws-proxy-rs`**: активный Rust-проект с готовыми сборками под OpenWrt, Entware, Android, Windows, macOS и Docker. Именно он вендорится в `vendor/tg-ws-proxy-rs`.
2. R2O был на **v2.8.2 (06.12.2026)**, актуальная версия — **v2.9.1 (23.12.2026)**. Обновление уже выполнено в `work/perf1` с сохранением интеграции R2O (`RouterPolicy`, REDIRECT-вход, наблюдатели `WsObserver`/`TcpObserver`, `embedded_defaults`).
3. Главные улучшения 2.9.x для R2O: меньший расход памяти на соединение, ленивая отправка пакетов в WebSocket без накопления всех частей кадра, аппаратное ускорение AES на ARM64, исправления гонок пула и FakeTLS. Часть улучшений пула/FakeTLS в R2O не активна (`pool_size = 0`, входящий FakeTLS не включён), но буферы, мост и relay затронуты напрямую.
4. Дополнительно в R2O-копии `ws_client.rs` применён перенос upstream-исправления 2.9.0: ожидание TLS/WebSocket-апгрейда вынесено в `Box::pin`, чтобы состояние рукопожатия не раздувало future при гонке кандидатов.
5. Остаются точки роста: `opt-level = "z"` для Telegram, `tungstenite/tokio-tungstenite 0.24` (актуально 0.30), дублирование legacy-моста/accept-loop, устаревшие patch-версии `tokio`/`rustls`/`h2` и дубли крипто-крейтов. Подробности и приоритеты — ниже.

## 2. Аудит проектов Telegram WS-прокси на GitHub

| Проект | Язык / лицензия | Активность и популярность | Что умеет | Вывод для R2O |
| --- | --- | --- | --- | --- |
| [valnesfjord/tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) | Rust, MIT | 424★, 31 форк, 5 открытых issue; последний push 23.12.2026; релиз **v2.9.1** 23.12.2026 | MTProto/WS, CF Worker, CF Proxy (WS/H2), MTProxy upstream, прямое TCP-резервирование, пул WS, прозрачный режим OpenWrt, SOCKS5, FakeTLS, LuCI APK/IPK, Entware, Android APK, Windows 7+, Docker | **Основной upstream и источник вендора.** Самый полный и живой Rust-вариант; менять на другой проект не нужно. Минус — релизы выходят часто, вендор нужно регулярно синхронизировать |
| [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) | Python, MIT | 12 171★, 717 форков, 322 открытых issue; последний push 13.12.2026; релиз v1.12.0 23.11.2026 | Оригинальный десктопный прокси с треем, Cloudflare Worker/Proxy, H2, пул, FakeTLS, медиа | Референс протокола и Worker-схемы (R2O использует производный `worker.js`). Для роутеров не подходит: Python runtime, десктопная обвязка, большой объём открытых issue |
| [MirrlyDev/Mirrly-TG-Proxy](https://github.com/MirrlyDev/Mirrly-TG-Proxy) | Kotlin + Rust-движок (`mirrlyengine`), GPL-3.0 | 496★, 13 форков, 5 issue; push 22.12.2026; Android 8+ | Нативный Android-шлюз: MTProto, SOCKS5, мульти-аплинк через Anycast CDN Flowseal и Cloudflare Worker WSS, без системного VPN | Полезен как источник идей для Android-клиента/UI, но это Android-приложение, а не библиотека для роутера; другая лицензия и собственный движок |
| [requiemxdxd/android-tg-ws-proxy](https://github.com/requiemxdxd/android-tg-ws-proxy) | Kotlin + OkHttp H2, MIT | 95★, 5 форков, 0 issue; push 09.12.2026; Android 7+ | Чистый Kotlin-порт ядра Flowseal v1.12.0, CF HTTP/2 пул, локальный MTProto на `127.0.0.1:1443` | Только как справка по Android-клиенту; для R2O не интегрируется |
| [Derigava/tg-ws-proxy-android](https://github.com/Derigava/tg-ws-proxy-android) | Kotlin + Flowseal core + ByeByeDPI, GPL-3.0 | 76★, 1 форк, 2 issue; push 20.12.2026; Android 7+ ARM64 | Локальный MTProto-прокси и DPI-bypass в одном APK | Не для роутера; GPL-3.0 |
| [Alexingin/tg-ws-proxy-android](https://github.com/Alexingin/tg-ws-proxy-android) | Rust-движок + Kotlin, GPL-3.0 | 19★, 1 форк, 1 issue; push 24.12.2026 | Android-порт Flowseal с Rust-движком, исправление «отвала через 10–15 минут» | Показательно, что Rust-ядро работает на Android, но проект маленький и не подходит как зависимость R2O |
| [d0mhate/-tg-ws-proxy-Manager-go](https://github.com/d0mhate/-tg-ws-proxy-Manager-go) | Go, MIT | 103★, 12 форков, 8 issue; последний push 20.05.2026 (7 месяцев без развития) | Компактный OpenWrt-порт Flowseal: SOCKS5/MTProto, CF, внешний MTProxy, TCP fallback, статический бинарник ~5 МБ | Мог бы быть альтернативой, но проект заброшен и проще по функциям; не меняем Rust-движок на Go |
| Многочисленные форки Flowseal с одинаковым описанием «TG WS Proxy 1.12.0» (18★) | Python | Созданы/обновлены 25.12.2026 | Копии описания Flowseal | Зеркала/спам, не рассматривать |

Дополнительно: `fastwebsockets` и `tokio-websockets` — это библиотеки WebSocket, а не готовые Telegram-прокси; проекты `mtg`, `mtproto-proxy`, `telemt`, `mtproto.zig` относятся к прямому MTProto-прокси, а не к WS-транспорту, и в этой задаче не сравнивались как замена.

## 3. Что дало обновление до tg-ws-proxy-rs 2.9.1

### 3.1. Числа upstream (ARM64 Linux musl, 2 vCPU, 1000 удерживаемых сессий, медиана 3 прогонов)

Источник — release notes v2.9.0:

| Маршрут | RSS в v2.8.3 | RSS в v2.9.0 | Изменение |
| --- | ---: | ---: | ---: |
| Direct WS | 43,59 МиБ | 32,69 МиБ | -25,0% |
| TCP fallback | 36,87 МиБ | 14,26 МиБ | -61,3% |
| Cloudflare WS | 43,77 МиБ | 32,81 МиБ | -25,0% |
| MTProxy | 29,00 МиБ | 14,31 МиБ | -50,6% |
| Upstream FakeTLS | 28,75 МиБ | 19,12 МиБ | -33,5% |
| Inbound FakeTLS | 43,56 МиБ | 37,66 МиБ | -13,5% |
| SOCKS5 → WS | 43,55 МиБ | 32,69 МиБ | -24,9% |

Полнодуплексная передача WebSocket ~513 МиБ в каждую сторону: **0,86 с CPU прокси в v2.9.0 против 7,89 с в v2.8.3** на той же машине.

Важно: это стенд upstream с 1000 сессий, пулом и собственным ws-client. R2O по умолчанию ограничивает Telegram 64 соединениями (`limits.rs`), использует свой ws-client/маршрутизацию и отключает пул (`pool_size = 0`), поэтому в R2O эффект будет меньше; числа задают направление и порядок, а не гарантию для конкретного роутера.

### 3.2. Что именно перенесено в R2O

- **Буферы релея**: `INITIAL_READ_BUF_SIZE = 1024`, `ClientReader::relay_buffer()`/`read_relay()`, рост до `CLIENT_READ_BUF_SIZE`/`RELAY_BUF_SIZE` только после полного чтения. В `proxy.rs` это используется в `bridge_ws` и `bridge_relay`.
- **Ленивая отправка WS-пакетов**: `MsgSplitter::packets()` вместо сбора `Vec<Vec<u8>>`; `reserve_exact` не даёт заголовку 1-МиБ пакета удвоить буфер на последних байтах. В `bridge_ws` пакет шифруется и отправляется по одному.
- **Освобождение состояния установления**: `AbortOnDrop` вокруг задачи выгрузки, `bridge_ws`/`bridge_relay` возвращают future без удержания шифров и неразделённого WebSocket, тест `session_long_bridges_only_retain_download_state` проходит.
- **Мост и релей**: единый `bridge_relay` для TCP/MTProxy, новый `bridge_ws` с наблюдателями R2O (`WsObserver`), сохранены stall-детект, коды закрытия, `client_write_resumed`, причины `BridgeEnd`.
- **Прочее из 2.9.1**: исправления пула и авто-продление (в R2O пул отключён), проверки FakeTLS (входящий FakeTLS в R2O не включён), новые поля конфигурации (`pool_auto_renew`, `transparent_allow_mark`) и диагностика `TransparentError` — доступны, но R2O их не использует.
- **R2O-интеграция сохранена**: `vendor/tg-ws-proxy-rs/src/router.rs`, `inbound/redirect.rs`, хуки в `inbound.rs`, `config.rs`, `server.rs`, `runtime.rs`, `transparent/relay.rs`, `proxy.rs`. Версия в `Cargo.toml` — `2.9.1`, `R2O.md` — `v2.9.1`, commit `fb764f716504a876b72adb38abd7bacbc117c590`, `Cargo.lock` обновлён.
- **R2O-копия `ws_client.rs`**: `timeout(timeout, Box::pin(attempt))` и `Box::pin(client_async_with_config(...))` в пробах — перенос upstream-исправления 2.9.0 против раздувания future во время TLS/WS-апгрейда.

Диф по `vendor/tg-ws-proxy-rs/src`: +1665/-892 строк; обновлены также upstream-тесты вендора.

## 4. Аудит нашего кода: находки и приоритеты

### P0 — выполнено

**TG-WS-PROXY-2.9.1.** Вендор был на 2.8.2, отставая на 3 релиза (2.8.3, 2.9.0, 2.9.1). Обновление выполнено, интеграция R2O сохранена, тесты вендора компилируются под Linux musl.

### P1 — рекомендуется сделать следующими

1. **Собственный `ws_client.rs` и `splitter.rs` не наследуют upstream-исправления автоматически.**
   - `crates/r2o-telegram/src/ws_client.rs` — отдельная копия (63 КБ), не вендорский `ws_client`; `Box::pin` уже добавлен в трёх местах, но при следующих обновлениях upstream нужно сверять этот файл вручную.
   - `crates/r2o-telegram/src/splitter.rs` до сих пор собирает `Vec<Vec<u8>>` в `split_and_encrypt` и не использует ленивый `packets()`/`reserve_exact`. Он задействован в `dc_discovery.rs` и legacy-`bridge.rs`, а не в основном мосте (там уже вендорский splitter 2.9.1). Стоит перенести ленивый итератор и `reserve_exact`, сохранив собственную проверку `MAX_PACKET_BYTES = 4 МиБ` и `error()`.
2. **`opt-level = "z"` для всего Telegram.** В корневом `Cargo.toml:14-17` профиль release — `opt-level = "z"`, `lto = "fat"`; `opt-level = 3` получают только `r2o-datapath`, `r2o-core` и `zopfli`. `r2o-telegram` и `tg-ws-proxy-rs` собираются с оптимизацией по размеру, тогда как upstream собирает движок с `opt-level = 3`. Нужно A/B: `[profile.release.package.r2o-telegram] opt-level = 3` и `[profile.release.package.tg-ws-proxy-rs] opt-level = 3` (или `"s"`), замерить размер ELF, CPU и пропускную способность на ARM64 и MIPSEL; без замеров не включать.
3. **`tungstenite`/`tokio-tungstenite` 0.24 → 0.30.** Оба `Cargo.toml` (R2O и вендор) закрепляют 0.24 (декабрь 2024); актуальная версия — 0.30.0 (11.07.2026), готовится 0.30.1. По CHANGELOG:
   - 0.25: `Payload`/`Bytes` с дешёвым клонированием, `WebSocketConfig::read_buffer_size`, устранение копий при чтении полных сообщений;
   - 0.26: `Message` использует `Bytes`/`Utf8Bytes`;
   - 0.27: исправлена производительность чтения больших сообщений (ограничение chunk'ов `max read_buffer_size`);
   - 0.28: размер `Error` уменьшен со 136 до 32 байт;
   - 0.30.1: оптимизация частичных записей и inline-подсказки для чтения.
   **Критично:** с 0.25 значение `read_buffer_size` по умолчанию — 128 КиБ на каждое WebSocket-соединение. При обновлении обязательно задать его явно (4–8 КиБ под роутеры), иначе память вырастет в разы. R2O сейчас задаёт только `write_buffer_size = 16 КиБ`, `max_write_buffer_size = 4 МиБ + 16 КиБ`, `max_frame_size/max_message_size = 4 МиБ` (`ws_client.rs:1365-1383`). Нужен поэтапный апгрейд с замером RSS на 64 соединениях и тестом на большие кадры.
   - Альтернативы: `tokio-websockets 0.13.4` (активен, 13.0 млн загрузок, строгий и быстрый, стоит оценить после 0.30); `fastwebsockets 0.10.0` — серверный, для клиента R2O не подходит; `soketto 0.8.1` — последнее обновление 2024, не кандидат.
4. **Дублирование production- и legacy-путей.** Основной путь — `upstream.rs:732` → `tg_ws_proxy_rs::server::run_with_listen` с `RouterPolicy`. При этом `crates/r2o-telegram/src/server.rs:180` (`run_with_listen`), `transparent_proxy::handle_transparent_client_with_runtime` и `bridge::bridge_transparent_ws` (`bridge.rs:311`, ~700 строк) используются только тестами/старым сценарием. Это риск расхождения исправлений (например, 16-КиБ stall и наблюдатели есть в обоих, но правки нужно дублировать) и лишняя сложность. Лучше удалить legacy-путь или перевести тесты на вендорский сервер, оставив из `bridge.rs` только константы/`ResponseProgress`/общие типы.

### P2 — после P1

5. **Устаревшие patch/minor-версии зависимостей** (подробная таблица в разделе 5): `tokio 1.53.1 → 1.55.0`, `h2 0.4.20 → 0.4.21`, `rustls 0.23.43 → 0.23.49`, `tokio-rustls 0.26.4 → 0.26.6`, `socket2 0.6.5 → 0.6.7`, `tracing 0.1.44 → 0.1.45`, `bytes 1.12.1 → 1.12.2`, `futures-util 0.3.33 → 0.3.34`. Это в основном stability/security-патчи; обновление требует обновить `.cargo/vendor` и `Cargo.lock`, затем `THIRD_PARTY_NOTICES.md`.
6. **Дубли крипто-крейтов**: одновременно живут `aes 0.8.4` и `0.9.3`, `cipher 0.4.4` и `0.5.2`, `ctr 0.9.2` и `0.10.1`, `sha2 0.10.9` и `0.11.0`, `rand 0.8.7/0.9.5/0.10.3`, `webpki-roots 0.26.11` и `1.0.9/1.0.12`. Старые версии тянут R2O-крейты и вендор, новые — `grammers-* 0.10.0`. Унификация уменьшит размер бинарника, но потребует миграции API `cipher 0.5`; на скорость основного тракта влияет слабо, поэтому низкий приоритет. `grammers-*` можно обновить до 0.12.0 отдельно.
7. **Резервы памяти в `limits.rs`**: `R2O_CONFIGURED_MAX_CONNECTIONS = 64`, `RUNTIME_RESERVE_PER_CONNECTION = 256 КиБ`, `WS_RX_INITIAL = 16 КиБ` — это константы C/D2O. После перехода на буферы с 1 КиБ фактический расход на соединение ниже, но менять резерв без полевых замеров RSS/PSS на 64–128-МиБ роутерах не стоит: ограничение 64 соединений сейчас является главным предохранителем.
8. **Логирование**: `log_session_closed` пишет `info` на каждое закрытие сессии с байтами и длительностью. Для домашнего роутера это нормально, но при большом числе мобильных переподключений на Android даёт лишние записи; можно перевести закрытие сессии в `debug` или семплировать после замера.
9. **Аллокатор**: `mimalloc`/`tikv-jemallocator` не рекомендуются для роутеров: статические бинарники вырастут, а арены и фоновые потоки добавят RSS. Сначала нужно измерить аллокации/CPU на текущем musl mallocng.
10. **Совместимость с ПК и Android**: серверная часть Telegram-прокси не зависит от ОС клиента; R2O уже обрабатывает обфусцированный префикс Android/iOS (`0xef` в `upstream.rs:77-82`), IPv6 и порт 80. Для Android-клиентов с `obfuscated2` на TCP 80 нужен `TG_TCP_PORTS="443 5222 80"` (по умолчанию 80 не включён — это осознанное ограничение). После обновления стоит проверить на реальном Android: голос, медиа, переключение Wi-Fi/LTE, IPv6-only сеть; на ПК — Telegram Desktop и отправку больших файлов.

### Worker.js (Cloudflare)

`docs/telegram-cloudflare/worker.js` уже содержит ограничения, снижающие риск переполнения: очередь TCP 4 МиБ/512 сообщений, `WS_HIGH_WATER_BYTES = 2 МиБ`, `WS_LOW_WATER_BYTES = 1 МиБ`, чанки WS по 64 КиБ, тайм-аут открытия TCP 5 с и закрытия 2 с, проверку подсетей Telegram по CIDR. Явных узких мест горячего пути не найдено; менять его в рамках этого обновления не потребовалось.

## 5. crates.io: версии и кандидаты

Данные crates.io API на 25.12.2026.

| Крейт | В R2O сейчас | Актуально | Комментарий |
| --- | --- | --- | --- |
| `tokio` | 1.53.1 | 1.55.0 (20.12.2026) | Обновить patch/minor; функция runtime не меняется |
| `tokio-tungstenite` / `tungstenite` | 0.24.0 | 0.30.0 (11.07.2026) | Крупный апгрейд с осторожностью к `read_buffer_size` (см. P1) |
| `h2` | 0.4.20 | 0.4.21 (24.11.2026) | Патч, обновить |
| `rustls` | 0.23.43 | 0.23.49 (11.12.2026); 0.24 только dev | Обновить в пределах 0.23; 0.24.0-dev не брать |
| `ring` | 0.17.14 | 0.17.14 | Последняя; менять на `aws-lc-rs 1.20.0` не нужно (сборка/размер на MIPS/ARM) |
| `tokio-rustls` | 0.26.4 | 0.26.6 | Патч |
| `socket2` | 0.6.5 | 0.6.7 | Патч |
| `bytes` | 1.12.1 | 1.12.2 | Патч |
| `futures-util` | 0.3.33 | 0.3.34 | Патч |
| `tracing` | 0.1.44 | 0.1.45 | Патч |
| `webpki-roots` | 0.26.11 | линия 1.0.12 | 0.26 — старая ветка; переход на 1.x связан с `tungstenite 0.30`/`rustls` |
| `aes` | 0.8.4 + 0.9.3 | 0.9.4 | Оставить 0.8 в вендоре до унификации; 0.9 уже есть через grammers |
| `ctr` | 0.9.2 + 0.10.1 | 0.10.1 | Унифицировать вместе с `cipher` 0.5 |
| `cipher` | 0.4.4 + 0.5.2 | 0.5.3 | Унификация — отдельной задачей |
| `sha2` | 0.10.9 + 0.11.0 | 0.11.3 | Унификация — отдельной задачей |
| `rand` | 0.8.7 + 0.9.5 + 0.10.3 | 0.10.5 | Три версии; старые тянут tungstenite/вендор |
| `grammers-crypto` / `grammers-mtproto` | 0.10.0 | 0.12.0 | Не горячий путь; обновить отдельно |
| `tokio-websockets` | нет | 0.13.4 (12.12.2026) | Активная быстрая альтернатива; оценить после `tungstenite 0.30` |
| `fastwebsockets` | нет | 0.10.0 (01.01.2026) | Серверная библиотека, для клиента не подходит |
| `soketto` | нет | 0.8.1 (2024) | Не развивается, не брать |
| `mimalloc` / `tikv-jemallocator` | нет | 3.7.3 / 0.8.0 | Не для роутеров: размер и арены; сначала замеры |

## 6. Проверки

Выполнено 25.12.2026 в `E:\r2o\work\perf1` (Windows-хост; для Linux-целей использованы обёртки `zig cc`, лежат в `work/tg-audit/`, в репозиторий не добавлены):

- `cargo check --offline --target x86_64-unknown-linux-musl -p r2o-telegram --all-targets` — **OK**.
- `cargo check --offline --target aarch64-unknown-linux-musl -p r2o-telegram --all-targets` с `--cfg aes_armv8` — **OK**.
- `cargo check --offline --target x86_64-unknown-linux-musl --manifest-path vendor/tg-ws-proxy-rs/Cargo.toml` (с патчем локального rustls) `--all-targets` — **OK**, тесты вендора компилируются.
- `cargo test --manifest-path vendor/tg-ws-proxy-rs/Cargo.toml --lib` на Windows-хосте — **99 passed, 1 failed**: `proxy::tests::a_pinned_ladder_re_probes_a_cooled_dc_ip_when_every_rung_fails` (сетевой тайминг-тест, к обновлению не относится; требует прогона в Linux CI).
- `cargo fmt --all --check` — **OK**; `rustfmt` изменённых файлов вендора — **OK**.
- `python -B scripts/release_notes.py check` — **OK** (1 фрагмент `.changes/telegram-tg-ws-proxy-2.9.1.json`).
- `python -B scripts/test-release-notes.py` — **OK (15 тестов)**; `test-release-changelog.py` в этом Windows-окружении не запускается из-за `ModuleNotFoundError: release_notes` (особенность запуска вне Linux CI, к изменениям не относится).

**Не проверялось в этом окружении:** исполняемые Linux-тесты `r2o-telegram` (включая `upstream.rs` RouterPolicy-тесты), QEMU/реальные роутеры OpenWrt/Keenetic, реальные клиенты Telegram Desktop и Android, замеры RSS/CPU/пропускной способности R2O до/после. Это обязательный следующий шаг приёмки.

## 7. План действий по приоритетам

1. **Сейчас:** прогнать Linux CI/QEMU и полевую проверку Telegram (ПК + Android: голос, медиа, переключение Wi-Fi/LTE, 64 соединения) на обновлённом вендоре; убедиться, что `RouterPolicy`-ветки Worker/CF Proxy/H2/5222 работают как раньше.
2. **P1:** `Box::pin` уже сделан; перенести ленивый `packets()`/`reserve_exact` в `crates/r2o-telegram/src/splitter.rs`; сделать A/B `opt-level = 3` для `r2o-telegram` и `tg-ws-proxy-rs`; спланировать апгрейд `tungstenite 0.30` с `read_buffer_size` 4–8 КиБ; удалить/унифицировать legacy `server.rs`/`bridge.rs`.
3. **P2:** обновить patch-версии (`tokio`, `h2`, `rustls`, `tokio-rustls`, `socket2`, `bytes`, `futures-util`, `tracing`); унифицировать крипто-крейты; пересмотреть `limits.rs` по полевым замерам; при необходимости снизить уровень логов закрытых сессий.
