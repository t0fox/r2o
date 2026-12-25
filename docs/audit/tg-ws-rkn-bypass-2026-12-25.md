# Как проекты обходят блокировки и баны РКН: TG WS Proxy и смежные решения

Дата: 25.12.2026. Дополнение к аудиту [tg-ws-proxy-2026-12-25.md](tg-ws-proxy-2026-12-25.md).

Изучены исходники и документация `Flowseal/tg-ws-proxy`, `valnesfjord/tg-ws-proxy-rs` (2.8.2/2.9.1), `Nekogram/WSProxy`, Android-портов (`requiemxdxd/android-tg-ws-proxy`, `MirrlyDev/Mirrly-TG-Proxy`, `Derigava/tg-ws-proxy-android`, `Alexingin/tg-ws-proxy-android`), Go-порта `d0mhate/-tg-ws-proxy-Manager-go`, а также материалы Zapret Wiki по WSS/Telegram, MTProxy/FakeTLS, JA4/SNI, белым спискам, блокировкам VPS и обходу белых списков (полный корпус `wiki/llms-full.txt`). Код R2O — `crates/r2o-telegram`, `docs/telegram-cloudflare/worker.js`, `vendor/tg-ws-proxy-rs` в `work/perf1`.

## 1. Короткий вывод

WSS-обход решает прежде всего **блокировку IP-адресов и подсетей Telegram**: трафик MTProto заворачивается в obfuscated2 и передаётся внутри WebSocket поверх настоящего TLS на порт 443 доменов веб-входа Telegram (`kwsN.web.telegram.org`) или доменов за Cloudflare (`kwsN.<свой домен>`), а при их недоступности — через туннель Cloudflare Worker. Для провайдера это соединение с Telegram Web или Cloudflare, а не с датацентром Telegram по «голому» MTProto.

Это не универсальная защита. Против каждого слоя у РКН/ТСПУ есть свой приём:

| Блокировка / фильтр | Помогает ли WSS | Чем обходят проекты | Ограничение |
| --- | --- | --- | --- |
| Блок IP/подсетей Telegram (`149.154.160.0/20`, `91.108.x.0/22` и др.) | Да | WSS через `kwsN.web.telegram.org` или Cloudflare (CF Proxy / Worker) | Сам веб-вход Telegram лежит в тех же подсетях и тоже может быть закрыт; остаётся Cloudflare |
| Блок подсетей Cloudflare/AWS по белому списку (23.06.2026 и волны) | Частично | Свой домен за Cloudflare, Worker, ротация доменов; при блоке всей подсети Cloudflare — не помогает | Нужен другой транспорт: прямой веб-релей Telegram, MTProxy на своём VPS, VPN/WARP, туннель через разрешённый сервис |
| SNI-фильтр `kwsN` в ClientHello (массово с 16.11.2026) | Да | SNI = базовый домен зоны, Host = `kwsN.<зона>` (R2O); подмена SNI на чужой домен (`sprinthost.ru` у Flowseal, `--fronting-domain` у tg-ws-proxy-rs); TLS Split (requiem); Worker на своём домене | Подмена SNI требует отключения проверки имени сертификата у клиента; для Cloudflare Worker нужен свой домен, а не только `workers.dev` |
| Блок по JA4 (FakeTLS Chrome 134 `…d8a2da3f94cd`, с мая 2026) | WSS — другой TLS-стек, не FakeTLS | WSS-клиенты используют настоящий TLS к Telegram/Cloudflare; Android-форки добавляют TLS Split/SNI/2B; серверные MTProxy — TCPMSS-фрагментацию ClientHello | У R2O rustls-JA4 не совпадает с заявленным `User-Agent Chrome 131` (находка `TG-WSS-FINGERPRINT`); для WSS это не подтверждённый блок, но проверять JA4 нужно |
| «Чёрная дыра»: TCP/TLS/101 есть, данных нет | Да, лечится таймаутом | Таймаут первого ответа MTProto 5,5 с (Android) / 10–20 с (R2O), уход на другую ступень | Слишком большой таймаут = долгие зависания; слишком малый = ложные отказы на холодных медиа |
| Заморозка после ~16 КБ (Cloudflare/Worker, мобильные сети) | Частично | Нарезка файлов по 8 КБ, переоткрытие соединения после 4–8 КБ на границе MTProto-пакета (ZaStoGram/Desktop), ранний stall-детект | В R2O пока только stall-сторож (20 с для медиа), без переоткрытия по 4–8 КБ — открытый пункт W2-29 |
| Лимит Cloudflare Worker 100 000 запросов/сутки (429/1027), 403, 503 | Да, при ротации | Несколько Worker-доменов, пауза до полуночи UTC при 429, ротация доменов CF Proxy, свой домен вместо публичного | Бесплатный тариф; при блокировке всех воркеров остаётся CF Proxy |
| DNS-подмена/перехват (8.8.8.8, 1.1.1.1, август 2026) | Да | DoH по прямому IP, кэш адресов, запасные домены, зашитые ingress-IP | R2O использует DoH (`d.webshiftvpn.ru`, `cloudflare-dns.com`, `dns.sb`) и запасной список доменов |
| Белые списки мобильных операторов / «суверенный интернет» | Нет | Туннель через разрешённый сервис (WebRTC-звонки в OlcRTC), VPN/WARP, разрешённые домены | WSS к Cloudflare/Telegram не помогает, если ни Cloudflare, ни Telegram не в белом списке |
| Полный бан IP зарубежного VPS (ноябрь 2026) | Не относится к WSS | WSS не требует своего VPS; для MTProxy/VPN — смена адреса, разделение входа/выхода, WARP | WSS зависит от доступности Cloudflare/Telegram, а не от репутации вашего VPS |

## 2. Как именно устроен обход в WSS-проектах

### 2.1. Официальный веб-вход Telegram (`kwsN.web.telegram.org`)

Используют Flowseal/tg-ws-proxy (по умолчанию только DC2/DC4), tg-ws-proxy-rs, ZaStoGram (Android/Desktop), requiemxdxd, Mirrly (заявляет как Anycast CDN; фактически это веб-релеи Telegram). Клиент подключается к ingress-IP нужного DC, в TLS SNI и HTTP Host ставит `kwsN.web.telegram.org` (или `kwsN-1` для медиа), первым кадром отправляет 64-байтный заголовок obfuscated2, далее — по одному MTProto-пакету на кадр.

Адреса входа по замерам Wiki (16.10.2026): DC1/DC3 — `149.154.174.100`, DC5 — `149.154.170.100`, DC2/DC4 — `149.154.167.220` и `149.154.167.99` (DNS отдаёт только `.99`, поэтому клиенты держат оба). У DC203 веб-релея нет. Это самая быстрая ступень (один TLS до Telegram, без Cloudflare), но она бесполезна там, где закрыты подсети Telegram; поэтому в современных проектах она — первая ступень лестницы, а не единственный путь.

### 2.2. Cloudflare Proxy / фронтинг доменом

Идея из `Nekogram/WSProxy` (Java, 2024): `Client ↔ WSProxy ↔ Cloudflare ↔ Telegram`. В зоне Cloudflare создаются оранжевые (proxied) A-записи `kws1…kws5`, `kws203` на IP датацентров Telegram, режим SSL — **Flexible** (Cloudflare терминирует TLS и идёт к Telegram по HTTP). Клиент открывает `kwsN.<домен>`; для провайдера это Cloudflare, а не Telegram.

Публичный пул — 20 доменов из `Flowseal/tg-ws-proxy/.github/cfproxy-domains.txt` (обфусцированы шифром Цезаря в коде Flowseal; R2O загружает и расшифровывает тот же список). Домены обновляются раз в час; при 503 (по наблюдениям ~40–50% попыток) идут повторы и ротация. Ограничения: блок подсетей Cloudflare ломает всю схему; Cloudflare видит SNI/Host, DC, объём и время, а ключ obfuscated2 лежит в первых байтах потока, поэтому транспортный слой посредник может снять (контент MTProto при этом защищён).

**Фильтр SNI `kwsN` (с 16.11.2026).** R2O уже обходит его для CF Proxy: `cf_ws_domains()` строит `kws{dc}.<zone>` (сырой DC, включая 203), а `cf_pool_tls_name()` в `ws_client.rs:568` подставляет в TLS SNI **базовый домен зоны `<zone>`**, оставляя `Host: kwsN.<zone>` (строки 1040–1041, комментарии 7–10). Сертификат Cloudflare покрывает apex и wildcard, а DPI в открытом ClientHello видит только `<zone>`. Flowseal и tg-ws-proxy-rs 2.9.1 в CF Proxy по-прежнему используют `kwsN.<zone>` как SNI; для прямых соединений Flowseal чередует обычный SNI и фронт `sprinthost.ru` (TLS без проверки hostname), tg-ws-proxy-rs получил флаг `--fronting-domain` (например, `sprinthost.ru`) — SNI чужой, Host остаётся целевым.

### 2.3. Cloudflare Worker (туннель TCP поверх WebSocket)

Worker (`cloudflare:sockets`) принимает WSS на `/apiws`, проверяет `dst` по сетям Telegram и открывает TCP к датацентру; для 5222 в R2O добавлен отдельный путь `/d2o/apiws/5222` и переменная `D2O_TG_5222_TARGETS`. Для провайдера это `*.workers.dev` или свой домен Cloudflare; IP Telegram скрыт полностью, поэтому Worker работает там, где закрыты и Telegram, и CF Proxy. Ограничения: бесплатный лимит 100 000 запросов/сутки (429/1027), 403/503, скорость ниже; на мобильных сетях туннель замирает после ~16 КБ. Проекты держат несколько Worker-доменов (ZaStoGram — 3 на разных аккаунтах; R2O — до 8 через `MAX_CF_WORKER_DOMAINS = 8`), ставят воркер на паузу при 429/5xx (Flowseal `_exhausted_until`, R2O cooldown/rate limit), а для обхода блокировки `workers.dev` можно привязать Worker к своему домену (R2O принимает любые домены Worker).

### 2.4. HTTP/2-мультиплексирование медиа

Flowseal (с 1.11.0), tg-ws-proxy-rs, R2O (`cf_h2.rs`) и requiemxdxd мультиплексируют медиа-потоки через `/api` по HTTP/2 к тому же CF-домену: одно TCP/TLS-соединение на пару DC+зона, меньше рукопожатий и нагрузки на Cloudflare. R2O применяет H2 только для DC1–DC5 (`routing.rs:910`), DC203 идёт через WSS CF Proxy/Worker; при проблемах оставляют fallback на WebSocket. У Flowseal есть `--no-h2` как обходной путь (были зависания на ~1,7 МБ, issue #1424).

### 2.5. Смягчение DPI на TLS и «серых» сетях

- **SNI-фронтинг/подмена SNI:** `sprinthost.ru` у Flowseal, `--fronting-domain` у tg-ws-proxy-rs; у R2O — apex-зона для CF Proxy.
- **TLS Split / разбиение ClientHello:** Android-порт requiem реализует режимы TLS Split (`Авто`/`Rec`/`SNI`/`2B`); Alexingin добавляет лабораторию, проверяющую SNI базового домена и разбиение ClientHello для обхода блокировки TLS к Cloudflare. В R2O такого разбиения для исходящего TLS нет (ClientHello rustls уходит одним сегментом); есть запасной plain HTTP:80 (`CF_TRANSPORT=auto`, гонка plain/TLS через `CF_PLAIN_TLS_HEDGE_DELAY=500ms`, `ws_client.rs:1134,1178-1205`), но он раскрывает метаданные.
- **DoH и прямые IP:** R2O разрешает CF-домены через DoH по зашитым IP (`cf_proxy_doh.rs:44-60`: `d.webshiftvpn.ru/31.31.207.68`, `cloudflare-dns.com/1.1.1.1`, `dns.sb/185.222.222.222`) и держит запасной список 20 доменов (`default_domains.rs:20-51`). Это защищает от подмены DNS, но не от блокировки IP Cloudflare.
- **Правила кадров:** первый бинарный кадр ≥64 байт (заголовок obfuscated2), один MTProto-пакет на кадр; в R2O это обеспечивают вендорский `MsgSplitter` и отправка 64-байтного relay init первым кадром. Нарушение даёт молчаливое соединение без данных, неотличимое от блокировки.
- **«Чёрная дыра» и заморозка 16 КБ:** таймауты первого ответа MTProto (5,5 с / 20 с для медиа) и stall-сторож; на туннеле Worker — нарезка по 8 КБ и переоткрытие после 4–8 КБ; у R2O stall-сторож есть (`FIRST_RESPONSE_TIMEOUT=10 с`, `MEDIA_RESPONSE_TIMEOUT=20 с`), а переоткрытия по 4–8 КБ пока нет.

### 2.6. FakeTLS и MTProxy (не WSS, но часть той же картины)

FakeTLS маскирует входящее подключение клиента к локальному/серверному MTProxy под HTTPS: ClientHello с HMAC в `client_random`, TLS SNI = домен прокси. С мая 2026 ТСПУ блокирует старый JA4 Chrome 134 (`t13d1516h2_8daaf6152771_d8a2da3f94cd`) в сочетании с одинаковым SNI и залпом ClientHello. Серверный прокси (mtproto.zig, telemt, teleproxy) **не может** изменить JA4/SNI, так как их формирует клиент; он может лишь дробить ClientHello через TCPMSS (88–256), ограничивать SYN-ACK/пейсинг, менять порты/домены/адреса. Клиентские решения: `tsrman/tg` (форк Telegram Android с Firefox-подобным JA4, джиттер 500–1000 мс, ленивый push), `tdlib-obf` (клиентский TDLib со свежим браузерным ClientHello), тестовый relay Flowseal со сменой JA4 и ротацией SNI. WSS-проекты обходят эту детекцию иначе: они не используют FakeTLS для внешнего соединения, а идут через настоящий TLS к Telegram/Cloudflare.

## 3. Проекты и их приёмы

| Проект | Платформа | Приёмы обхода | Слабые места |
| --- | --- | --- | --- |
| **Flowseal/tg-ws-proxy** | Python, Windows/macOS/Linux, трей | WSS-пул к `kwsN.web.telegram.org` (DC2/4 по умолчанию), прямой SNI/фронтинг `sprinthost.ru`; 20 CF-доменов; Worker; H2 для медиа; FakeTLS-вход (`ee`); upstream MTProxy; ротация доменов и пауза Worker при 429 | Python/десктоп, 322 issue; CF-домены как SNI `kwsN` (не apex); по умолчанию только DC2/4; Worker-лимиты; Desktop не отключает CDN-редиректы |
| **valnesfjord/tg-ws-proxy-rs** | Rust, OpenWrt/LuCI, Entware, Android, Windows 7+, Docker | То же ядро + пул WS, `--fronting-domain`, SOCKS5, прозрачный режим, входящий/исходящий FakeTLS, H2 медиа; сборки под роутеры | В 2.9.1 CF Proxy всё ещё использует `kwsN.<zone>` как SNI; R2O-форк ушёл вперёд с apex-SNI; Android-приложение отдельное |
| **R2O (`r2o-telegram`)** | Роутер OpenWrt/Keenetic; LAN-клиенты ПК/Android | Только Cloudflare-лестница: Worker → CF Proxy WS/H2; apex-SNI для CF Proxy (обход фильтра `kwsN`); `CF_TRANSPORT=auto` (TLS + plain:80); DoH по IP; список доменов Flowseal + запасной; до 8 Worker-доменов; правила кадров; stall-сторож; H2 только DC1–5, DC203 через CF WS/Worker; Worker 5222 | Нет прямого веб-релея Telegram и TCP; при блокировке подсетей Cloudflare/белом списке обход невозможен; нет нарезки Worker-туннеля по 4–8 КБ (W2-29); не решает звонки (UDP); JA4 rustls ≠ Chrome UA |
| **ZaStoGram Android/Desktop** (Forgejo, не GitHub) | Встроенный WSS-транспорт в клиент | Лестница: официальный релей DC1–5 (два адреса для DC2/4) → 20 CF-доменов → 3 Worker → снова CF-домены; паузы по сетям, таймауты 5,5/20 с, DC203 через CF-домены, нарезка туннеля 4–8 КБ, отказ от CDN-редиректов на Android | Только собственный клиент; звонки WSS не несёт; зависит от Cloudflare; исходники ушли с GitHub |
| **ZapretGUI `telegram_proxy`** | Локальный MTProxy/SOCKS5-мост (Forgejo) | Та же лестница + внешние SOCKS5 в конце; 20 доменов и 3 Worker; каталог ingress-адресов DC1–5 | Зависит от внешних SOCKS5; исходники на Forgejo, не на GitHub |
| **Nekogram/WSProxy** | Java, 2024, 25★ | Родоначальник схемы «клиент ↔ WSProxy ↔ Cloudflare ↔ Telegram» | Не развивается; только идея CF-фронтинга |
| **requiemxdxd/android-tg-ws-proxy** | Kotlin + OkHttp, Android 7+ | Чистое Kotlin-ядро (~2 МБ APK): CF H2-пул, CF WS TLS→80 fallback, Worker, маршруты DC2/4 с SNI-фронтингом, TLS Split (Авто/Rec/SNI/2B), Happy Eyeballs, ping/pong watchdog 4,5 с, автоподбор RTT | Только Android; нет роутерной интеграции; Android-фоновые ограничения |
| **MirrlyDev/Mirrly-TG-Proxy** | Kotlin + Rust `mirrlyengine`, Android 8+ | MTProto-шлюз через `kwsN.web.telegram.org` + пул WS/DoH/Happy Eyeballs; SOCKS5-шлюз через Cloudflare Worker (TCP + UDP ASSOCIATE); FSM сети/поколения, WARP/AmneziaWG-генератор | Заявления про «Anycast CDN Telegram» неточны (это веб-релеи Telegram); GPL-3.0; не для роутера; звонки только через SOCKS5 |
| **Alexingin/tg-ws-proxy-android** | Rust-движок + Kotlin | Прямой WSS/CF TLS/CF HTTP/Worker; запоминает рабочую сеть и TLS/HTTP; SNI-подмена не первой; Worker cooldown 429 до полуночи UTC; лаборатория 28 КБ и обхода TLS-блокировки (SNI базового домена, разбиение ClientHello) | Небольшой форк (19★); GPL-3.0; только Android |
| **Derigava/tg-ws-proxy-android** | Kotlin + Flowseal core + ByeByeDPI | Локальный MTProto-прокси + DPI-bypass VPN для YouTube/Discord | Android 7+ ARM64; GPL-3.0; не для роутера |
| **d0mhate/-tg-ws-proxy-Manager-go** | Go, OpenWrt | Статический бинарник SOCKS5/MTProto, CF Proxy/Worker, внешний MTProxy, TCP fallback | Заброшен с мая 2026; проще по функциям |
| **Flowseal/zapret-discord-youtube, bol-van/zapret / Zapret2, ByeByeDPI** | ПК/Android, пакетный DPI-десинк | Не WSS: фейки/сплиты/дизордер TCP/QUIC, подмена SNI, WinDivert; закрывают YouTube/Discord и **UDP-звонки** Telegram; ByeByeDPI — Android VPN-bypass | Не заменяют WSS для блокировки IP Telegram; требуют прав/клиента; звонки — их зона, а не WSS |
| **mtproto.zig, telemt, teleproxy** | Серверный MTProxy/FakeTLS на VPS | Свой VPS вне РФ, TCPMSS-фрагментация ClientHello, SYN-ACK pacing, разные порты/домены, FakeTLS, nginx-маскировка | VPS IP может попасть в полный бан; JA4/SNI клиента сервер не меняет |
| **tsrman/tg, tdlib-obf** | Клиентские форки | Смена FakeTLS JA4 на Firefox-подобный/свежий, джиттер, ротация SNI, ECH и др. | Неофициальные клиенты; не относятся к WSS-мостам |
| **OlcRTC, WEB-прокси Telegram (`tproxy-server`)** | Go/разные, туннель через WebRTC или свой домен | Обход белых списков через разрешённый сервис (Jitsi/Телемост/WbStream) или трафик внутри обычного сайта; полный туннель, не только Telegram | Бета/свой сервер/домен; домен легко заблокировать; зависит от разрешённого сервиса |

## 4. Что из этого уже есть в R2O и где пробелы

| Приём | Где в R2O | Статус |
| --- | --- | --- |
| Только Cloudflare-маршруты (Worker → CF Proxy), без прямого Telegram relay/TCP | `routing.rs:776-932`, тест `legacy_flags_cannot_enable_direct_wss_or_tcp` (`routing.rs:2150`) | Осознанный выбор; минус — при блокировке Cloudflare/белом списке нет запасного пути. Прямой `kwsN.web.telegram.org` (с адресами DC1–5 и двумя адресами DC2/4) мог бы быть быстрее и устойчивее там, где работает |
| SNI = apex зоны для CF Proxy, Host = `kwsN.<zone>` | `ws_client.rs:563-574, 1040-1041` | Реализовано; обходит фильтр `kwsN` с 16.11.2026, опережает Flowseal/upstream |
| Сырой DC в CF Proxy (`kws203.<zone>`) | `ws_client.rs:1451-1459` | Реализовано; H2 только для DC1–5 (`routing.rs:910`), DC203 идёт WS CF/Worker |
| До 8 Worker-доменов, cooldown/429 | `config.rs:12`, `routing.rs`, `cf_domain_pool.rs` | Реализовано; поддержать свои домены Worker вместо `workers.dev` |
| TLS + plain HTTP:80 Auto | `ws_client.rs:1134, 1178-1205`, `config.rs:345-349` | Реализовано; plain раскрывает метаданные, но спасает при блокировке TLS к Cloudflare |
| DoH по прямым IP + запасной список доменов | `cf_proxy_doh.rs:44-60`, `default_domains.rs:20-51` | Реализовано |
| Правила кадров 64 байта / один пакет | вендорский `MsgSplitter`, `bridge_ws`; тесты `upstream_frame_sizes` | Реализовано |
| Таймауты «чёрной дыры» | `bridge.rs:28-29`: `FIRST_RESPONSE_TIMEOUT=10 с`, `MEDIA_RESPONSE_TIMEOUT=20 с`; `WssFeedback::wait_for_stall` | Реализовано |
| Нарезка Worker-туннеля по 4–8 КБ и переоткрытие | нет | **Пробел W2-29.** На мобильных сетях туннель замирает после ~16 КБ; R2O ждёт 20 с и закрывает, крупные файлы могут не догружаться или идти рывками |
| TLS Split / разбиение ClientHello для CF TLS | нет | **Пробел.** Android-порты и Alexingin используют TLS Split/SNI; в R2O есть только SNI apex и plain HTTP |
| Проверка JA4/соответствие UA | `ws_client.rs` ставит `User-Agent Chrome 131` при rustls | **Риск TG-WSS-FINGERPRINT.** Для WSS блок по JA4 не подтверждён, но отпечаток и UA не согласованы; нужно измерить JA4 на роутере/ПК |
| Звонки Telegram (UDP) | WSS не несёт; R2O имеет отдельный модуль WARP | **Ограничение транспорта.** Нужен Zapret/ByeByeDPI/VPN; WSS-часть звонки не обслуживает |
| Белые списки / блок подсетей Cloudflare | нет обходного пути | WSS сам по себе не поможет; нужен прямой relay/MTProxy/VPN/WARP/WebRTC-туннель |

## 5. Рекомендации для R2O

1. **P0/P1 — закрыть 16-КБ заморозку Worker-туннеля (W2-29).** На медиа через Worker (и, возможно, CF Proxy на мобильных сетях) ограничивать объём на одном WSS-соединении (4–8 КБ после заголовка) и переоткрывать соединение на границе MTProto-пакета; либо резко сокращать `MEDIA_RESPONSE_TIMEOUT` при простое и сразу переключать маршрут. Это прямое соответствие практике ZaStoGram/Desktop и ускорит большие файлы.
2. **P1 — оценить добавление прямого веб-релея Telegram как дополнительной ступени.** `kwsN.web.telegram.org` с ingress-таблицей (DC1/3 `149.154.174.100`, DC5 `149.154.170.100`, DC2/4 `149.154.167.220` и `.99`), корректной обработкой `302`/`X-Redirect-Host` и двух адресов DC2/4. Это даст быстрый путь без Cloudflare там, где он открыт, и спасёт при блокировке CF-подсетей. Решение архитектурное: сейчас R2O сознательно `cloudflare_only`; если оставлять только Cloudflare, зафиксировать это в документации как границу применимости.
3. **P1 — Worker на своих доменах.** Рекомендовать в инструкции привязку Worker к собственному домену (Cloudflare Workers Custom Domain), а не только `*.workers.dev`; это обходит SNI/доменные списки `workers.dev` и выглядит как обычный сайт. Проверить, что `worker.js` и путь 5222 работают на кастомном домене.
4. **P2 — проверить необходимость TLS Split для CF.** Если в полях видно, что TLS к Cloudflare зависает/рвётся, а plain HTTP:80 работает, рассмотреть разбиение ClientHello (MSS-clamp/фрагментация записи) для CF TLS, как в Android-портах. Не включать по умолчанию без замеров: усложняет TLS и может ломать часть сетей.
5. **P2 — измерить JA4 WSS-соединений R2O** (`tls.browserleaks.com/json` или локальный JA4-калькулятор), при необходимости согласовать `User-Agent` с реальным отпечатком; не выдавать rustls за Chrome без проверки.
6. **Звонки и белые списки.** В документации явно разделить: WSS — только MTProto/TCP (чаты, медиа), звонки идут по UDP и требуют Zapret/ByeByeDPI/VPN; при белых списках/блокировке Cloudflare нужен другой транспорт (WARP/VPN, MTProxy на VPS, OlcRTC-подобный туннель).
7. **Безопасность цепочки.** Помнить, что на CF Proxy/Worker TLS заканчивается на Cloudflare: владелец домена/воркера видит DC, объём и время, а obfuscated2 не защищает транспортный слой; MTProto-контент остаётся защищён. Свой домен и свой Worker предпочтительнее публичных.

## 6. Источники и ограничения

- Zapret Wiki (локальный корпус `wiki/llms-full.txt`): [WSS для Telegram: MTProto внутри WebSocket](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-transport), [Ограничения WSS](https://vzvbllsxjz.zapret.moe/mtproxy/telegram-wss-limits), [Кто может менять JA4/SNI](https://vzvbllsxjz.zapret.moe/mtproxy/ja4-sni-client-side), [MTProxy и mtproto.zig](https://vzvbllsxjz.zapret.moe/mtproxy/mtproto-zig), [tsrman/tg](https://vzvbllsxjz.zapret.moe/mtproxy/tsrman-tg-android-faketls), [блок JA4](https://vzvbllsxjz.zapret.moe/DPI/browser-ja4-fingerprint-block), [блок подсетей Cloudflare/Amazon](https://vzvbllsxjz.zapret.moe/DPI/subnet-whitelist-blocking-2026), [полный бан VPS](https://vzvbllsxjz.zapret.moe/DPI/vps-full-ip-block-tspu-november-2026), [OlcRTC](https://vzvbllsxjz.zapret.moe/DPI/olcrtc), [WEB-прокси](https://vzvbllsxjz.zapret.moe/tproxy/tproxy-blocking).
- GitHub: [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) (docs/RU/CfProxy.md, CfWorker.md, proxy/config.py, pool.py, raw_websocket.py, cf_h2.py), [valnesfjord/tg-ws-proxy-rs](https://github.com/valnesfjord/tg-ws-proxy-rs) (v2.9.1: config.rs, ws_client.rs, proxy.rs), [Nekogram/WSProxy](https://github.com/Nekogram/WSProxy), [requiemxdxd/android-tg-ws-proxy](https://github.com/requiemxdxd/android-tg-ws-proxy), [MirrlyDev/Mirrly-TG-Proxy](https://github.com/MirrlyDev/Mirrly-TG-Proxy), [Alexingin/tg-ws-proxy-android](https://github.com/Alexingin/tg-ws-proxy-android), [Derigava/tg-ws-proxy-android](https://github.com/Derigava/tg-ws-proxy-android), [d0mhate/-tg-ws-proxy-Manager-go](https://github.com/d0mhate/-tg-ws-proxy-Manager-go), [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube), [olcrtc](https://github.com/openlibrecommunity/olcrtc), [tproxy-server](https://github.com/telegramdesktop/tproxy-server), [mtproto.zig](https://github.com/sleep3r/mtproto.zig), [tdlib-obf](https://github.com/telemt/tdlib-obf).

Ограничения: в этом окружении не проводились живые замеры из российской сети и на реальных Android/ПК-клиентах; выводы о механизмах РКН/ТСПУ опираются на исходный код проектов и измерения сообщества из Wiki, часть из них — наблюдения, а не опубликованная спецификация. Перед внедрением изменений (особенно прямого relay и TLS Split) нужны стенд/полевые A/B на OpenWrt/Keenetic и Android.


## 7. Реализация по итогам аудита (25.12.2026)

Внедрено в рабочем дереве `work/perf1`:

- **Заморозка Worker-туннеля (W2-29).** В вендоре добавлен мост `bridge_reconnecting_tunnel`: Worker-WSS переоткрывается после `TG_CF_WORKER_CHUNK_BYTES` (по умолчанию 6144 байта) на границе пакета MTProto, клиентский TCP и наблюдатель сохраняются, недописанные байты переносятся в новый сегмент. `RouterPolicy::reconnect_ws` в R2O выбирает только Worker-туннель без создания новой сессии телеметрии. Для Worker-туннеля `WORKER_MEDIA_RESPONSE_TIMEOUT` сокращён до 6 с. Проверено тестом `worker_tunnel_reopens_at_mtproto_packet_boundary`.
- **TLS Split для Cloudflare.** `SplitTcpStream` в `tg-ws-proxy-rs::tls_split` оборачивает TCP для WSS и HTTP/2; `TG_CF_TLS_SPLIT` = `auto`/`record`/`sni`/`header2b`/`off`, по умолчанию `auto` (два корректных TLS-рекорда с границей внутри SNI). Проверено реальным TLS-handshake rustls через разбитый ClientHello.
- **JA4 / TLS-профиль.** Порядок шифров rustls приведён к Chrome-префиксу; локальный перехват ClientHello дал JA4 `t13d101000_61a7ad8aa9b6_256757383079` для WSS (10 шифров, 10 расширений, без ALPN). Полного совпадения с Chrome нет (нет GREASE и полного набора расширений); риск задокументирован.
- **WebSocket-стек.** `tungstenite`/`tokio-tungstenite` обновлены 0.24 → 0.30; `read_buffer_size` = 8 КиБ, запись 16 КиБ, кадр/сообщение 4 МиБ. R2O `splitter.rs` переведён на ленивый `packets()` с `reserve_exact`, `bridge.rs` и `dc_discovery.rs` используют ленивую отправку.
- **Worker на своём домене и границы WSS.** Обновлены `docs/telegram-cloudflare/README.md` и `docs/reference.md`: Custom Domain для Worker, 16-КиБ заморозка и переоткрытие, TLS Split, UDP-звонки, белые списки, CDN-редиректы. `TG_CF_WORKER_CHUNK_BYTES` и `TG_CF_TLS_SPLIT` добавлены в экспорт `router/S99r2o` и списки ключей панели.

**Что сознательно не внедрялось.** Прямой веб-релей `kwsN.web.telegram.org` и прямой TCP к Telegram не добавлялись: по требованию приоритет только CF Proxy/Worker. Пункты `opt-level = 3` и обновление patch-версий зависимостей требуют отдельного A/B и обновления локального патча rustls; без замеров не включались. UDP-звонки и белые списки остаются вне возможностей WSS и требуют Zapret/ByeByeDPI/VPN/MTProto на VPS.
