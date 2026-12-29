# Реестр находок аудита R2O

[Сверка 15 декабря 2026 года](evidence.md#ev-docs-1215) выполнена по [`a98a26a`](https://github.com/t0fox/r2o/tree/a98a26adf56ab7e9e79f0132a79889f356f2fc93). Изменения после `ff82754` до этой точки касаются документов и выпущенных заметок. Ссылки на строки закреплены за проверенным кодом. В протоколах с датой сохранены исходные номера строк и ревизии.

Исходная проверка классификации проходила на `f4d8181`/`fbfb7bd` и `3a23e8d`. [Отчёт 10 декабря](classification-plan-selection-2026-12-10.md) показывает состояние до последующих исправлений. В таблицах ниже статус относится к конкретной находке. Наличие реализации и проверка на реальной сети учитываются отдельно.

Адреса узлов в полевых примерах заменены согласованными обозначениями. [Как читать обезличенные записи](evidence.md#ev-docs-1215)

## Сводка сверки 15 декабря

| Участок | Что подтверждает код | Что остаётся проверить |
| --- | --- | --- |
| [TLS-ACK](#tls-ack) | ACK, входящие данные, закрытие и тайм-аут разделены. | Прикладной результат конкретного клиента и адресное объяснение сбоя. |
| [DISC-VERDICT-FALLBACK](#disc-verdict-fallback), [DISC-PROPS-GATE](#disc-props-gate) | Вердикт ограничивает общий перебор. Для вопросов о свойствах проверяются транспорт, исход и наличие измеренного варианта. | Выигрыш на сопоставимом холодном запуске. |
| [DISC-CLUSTER-REUSE](#disc-cluster-reuse), [DISC-SINGLE-PROOF](#disc-single-proof) | Выбор учитывает кластер и прежнее представление ключа. Уровень записи зависит от источника подтверждения. | Новая цель требует своего измерения. |
| [DISC-IPV6-PREFERENCE](#disc-ipv6-preference) | Общее решение для SYN присутствует, в шаблоне выключено. | Отдельный полевой опыт с рабочим IPv6 и видимыми ответами A и AAAA. |
| [DISC-DISCORD-ROLE](#disc-discord-role) | См. изменения для [стрима](evidence.md#ev-discord-stream-38) и [голоса](evidence.md#ev-discord-voice-39). | Не распространять замеры Cudy OpenWrt на Keenetic и другие сети. |
| [TG-MEDIA-STALL](#tg-media-stall) | Проверки маршрута и тайм-аут передачи разделены. | Скорость фактического файла и повтор после отказа в том же DC. |
| [PANEL-UI](#panel-ui) | Просмотр на Keenetic и OpenWrt отделён от прав управления. | Фактические адреса, настройки и заголовки конкретного VPN или прокси. |

## Оглавление

- [Метод сверки](#method)
- [Классификация и открытые вопросы](#status-open) — [TLS](#tls-ack), [классификация](#class-audit), [Discovery](#disc-generic), [Telegram](#tg-wss-fingerprint)
- [Частично реализовано](#status-partial) — [браузерный TLS](#tls-client-proof), [IPv6](#disc-ipv6), [Discord](#disc-discord-role), [платформы](#plat-doh3)
- [Реализовано](#status-done) — [удержание памяти](#mem-lifetime), [веб-панель](#panel-ui), [TCP/TLS](#tls-multicut), [ранний выбор](#disc-group), [firewall](#plat-firewall), [NFQUEUE](#nfq-measure), [аватарки YouTube](#yt-avatar)
- [Требует проверки](#status-verify) — [полевая матрица](#verify-matrix), [видеосерверы и TCP](#verify-video-source), [PPE/FastNAT](#plat-ppe), [ресурсные замеры](#verify-nfq)
- [Отклонено](#status-rejected) — [TCP-окно](#reject-wssize), [жёсткие бюджеты](#reject-budget), [широкое обобщение](#reject-unverified)

<a id="method"></a>

## Метод сверки

- **Открыто** — остаётся вопрос, указанный в записи. **Частично реализовано** — часть механизма работает, границы указаны в находке. **Реализовано** — механизм или исправление есть в коде. **Требует проверки** — для вывода нужны дополнительные стендовые или полевые результаты. **Отклонено** — прежний вариант отменён либо исключён из принятой архитектуры.
- Сопоставляйте исход клиента отдельно от `APPLIED`, TCP ACK, TLS/QUIC и полного обмена приложения. Проверяйте контекст адреса, порта, семьи IP, транспорта и профиля. При сравнении базовый и новый запуск должны иметь одинаковые нагрузку и исходный каталог. [BlockCheck](https://vzvbllsxjz.zapret.moe/Zapret/Blockcheck.md) · [Исторические источники и ограничения](evidence.md#ev-w1-35)
- Идентификаторы находок постоянны. Для нового аудита обновляйте запись и её статус здесь, а источники, условия испытания и измерения добавляйте в соответствующий раздел [evidence.md](evidence.md#ev-method). Для измерений указывайте Git SHA, платформу, сборку, состояние каталога и границу между проверенным исходом и гипотезой.

<a id="status-open"></a>

## Классификация и открытые вопросы

В этом разделе сохранены связи между исходными находками и принятыми решениями. Исправленные пункты отмечены в заголовках и сводке.

<a id="tls-ack"></a>

### TLS-ACK · Различение ACK и ответа реализовано

**Исходная проблема 10 декабря.** Читаемость сокета могла засчитываться как ACK без разбора ответа. В `a98a26a` эта ветка различает четыре исхода. Поступление данных требует дальнейшего разбора TLS. [Код пробы](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/response.rs#L1171) · [W1 №3](evidence.md#ev-w1-09) · [W2 №4](evidence.md#ev-w2-25) · [CLS-15](evidence.md#ev-cls-15) · [Стенд A/B](evidence.md#ev-w1-23)

**Реализовано 11 декабря.** Проба теперь возвращает `Acked`, `Replied`, `Closed` или `NotAcked`: перед проверкой `TIOCOUTQ` она читает сокет через `MSG_PEEK|MSG_DONTWAIT` и `SO_ERROR`, а после опустевшей очереди даёт ответу окно 100 мс. Классификатор оставляет `Response` только для чистого `Acked`; при `Replied`/`Closed` ставит `Inconclusive` с отдельной причиной, чтобы не объявлять фильтр ответа при реальном TLS-ответе или RST. Тесты на loopback: accept+reply → `Replied`, accept+shutdown → `Closed`, accept+чтение без ответа → `Acked`; тесты классификатора для `Replied`/`Closed` прошли на aarch64. Целевой A/B предыдущей сборки и кандидата на YouTube дал по 2/3 видео у обоих; матрица в тот период была искажена внешними тайм-аутами. [W2 №4](evidence.md#ev-w2-25)

<a id="tls-address-response"></a>

### TLS-ADDRESS-RESPONSE · Адресный отказ после ACK

Классификатор уже может вернуть `Verdict::Response` после ACK ClientHello, но в этой ветке итоговый `address_failure` выставляется для `Verdict::Address`. Отдельное доказательство фильтра ответного направления и проверка другого адреса остаются предметом исходной находки. Контроль с тем же IP помогает отделить адресный случай от имени. До проверки повтор на другом адресе остаётся гипотезой восстановления. Уточнение 10 декабря: `known_plans_allowed` закрывает известные планы, а общий `FallbackQueue` в `main.rs:24854-24857` теперь требует `content_bypass_allowed`, поэтому `Response` больше не получает до 49 бесполезных кандидатов. Адресное переключение после `Response` и повтор через 45 с остаются открытой частью находки. [Ветка классификатора](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/classify.rs#L2611) · [Результат Discovery](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L31698) · [Fallback с гейтом](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L24854) · [W2 №2](evidence.md#ev-w2-23) · [CLS-01](evidence.md#ev-cls-01) · [CLS-18](evidence.md#ev-cls-18)

**Проверка 11 декабря.** Кандидат с отдельным `address_response` и address switch прошёл юнит-тесты, но A/B в одном окне ухудшил матрицу: Discord UI 1/3 против 2/3, LinkedIn 1/3 против 3/3, Facebook 1/3 против 3/3, Rutor.info 1/3 против 2/3 при улучшении YouTube video 3/3 против 1/3. Изменение откатано и не опубликовано; патч сохранён локально, находка остаётся открытой. [CLS-23](evidence.md#ev-cls-23)

<a id="tls-http-status"></a>

### TLS-HTTP-STATUS · Полный HTTP-ответ и доступность ресурса

Обычный HTTPS fetch может отметить полный ответ со статусом от 200 как `application_verified` после исключения известных заглушек и дополнительных проверок. В профильных путях применяются собственные критерии, в том числе 200/206 для ресурса и WebSocket-ответ для соответствующей проверки. Исторический 400/404 бывает свидетельством живого HTTP на служебной точке, а 503 может означать недоступность пользовательского ресурса при рабочем TLS и применённом плане. Критерий приёмки — различать протокольный результат, ожидаемый ответ и пользовательский отказ в зависимости от ресурса. Уточнение 10 декабря: существующий тест `fetch.rs:7180-7186` прямо утверждал `403 → application_verified`; на direct-clear пути полный 401/403/407/429/5xx получил длительный отдых вместо повтора через 15 с (`r2o_discovery_settle_direct_http`). **Реализовано 11 декабря:** в candidate path полный 4xx/5xx теперь даёт `R2oRequestPageLevel::ProtocolResponse`, `application_verified=false` и не запускает повтор бюджета пакетов; 2xx/3xx/101 остаются прикладными уровнями по прежним правилам. Тест `complete_4xx_is_protocol_response_not_application` и все 69 `fetch::tests` прошли на aarch64. [Обработка статуса](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/fetch.rs#L2831) · [Прямой HTTP-исход](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6050) · [W2 №5](evidence.md#ev-w2-26) · [CLS-02](evidence.md#ev-cls-02) · [CLS-18](evidence.md#ev-cls-18) · [CLS-22](evidence.md#ev-cls-22) · [Результаты A→B](evidence.md#ev-gt-05) · [HTTP/3 и RPDB](evidence.md#ev-pl-08)

<a id="tls-short-hello"></a>

### TLS-SHORT-HELLO · Контроль короткого ClientHello при малом TCP-окне

ACK-проба отправляет переданный ClientHello, а ветка `NotAcked` не выполняет специальную вторую пробу с коротким профилем. В отчёте сравнивались modern 1 530 байт и окно порядка 1 448 байт. Приёмка требует отдельного стенда с малым окном и проверки, что различимы большой ClientHello, полное молчание и валидный TLS-ответ. Разрез TLS-записи по префиксу рассматривается в [TLS-PREFIX](#tls-prefix). [ACK-классификация](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/classify.rs#L2611) · [W2 №6](evidence.md#ev-w2-27)

<a id="class-audit"></a>

### CLS-AUDIT · Углублённый аудит классификации и выбора планов

Отдельный отчёт: [classification-plan-selection-2026-12-10.md](classification-plan-selection-2026-12-10.md). Проверены Wiki, дерево `Verdict`, `ResultKind/Evidence`, выбор известных планов, групп, sibling, property-вопросов, fallback, объёмной проверки, HTTP-подтверждения и обучения. Ниже — новые находки и уточнения; источники и сценарии — в [CLS-00…CLS-17](evidence.md#ev-cls-00).

**Вывод по `a98a26a`.** Выбор общего перебора зависит от вердикта. Ключ группы включает кластер. При первом сохранении различаются клиентская и пробная привязки. Остаётся различать полный HTTP-ответ и пригодность полученного ресурса. См. [TLS-HTTP-STATUS](#tls-http-status).

**Реализация 10 декабря.** Ветка перебазирована на `origin/main` `3a23e8d`, собрана и развёрнута замена существующих файлов `r2o-20261210-audit`: controller SHA-256 `24721083…db3e71` (9 033 720 байт), datapath SHA-256 `58395dac…76e5ca` (1 853 160 байт). Исходные бинарники сохранены в локальной резервной копии; временные файлы на роутере удалены. Проверки: `content_bypass_gate_rejects_terminal_verdicts`, `direct_http_proof_requires_a_complete_response_for_the_measured_endpoint`, `partial_finish_retry_matches_donor`, `groups::tests::cluster_scopes_group_votes_and_zero_is_wildcard`, `r2o_fallback::tests::fallback_plans_match_donor`, `r2o_fallback::tests::fallback_queue_batches_and_tried_hashes_match_donor` — все прошли на aarch64. Холодная матрица 3×: YouTube video 1/3 → 2/3 (в успешных прогонах первый кадр и 12 с стабильного воспроизведения), LinkedIn 2/3 → 3/3, YouTube home 2/3 → 3/3, probes 691 → 390, targets 71 → 89, plans 9 → 6. Rutracker, Rutor.info и Instagram дали 2/3 из-за одновременного внешнего замедления во втором прогоне; первый и третий прогоны открыли их за 1,9–2,7 с. После перезапуска R2O повторный контрольный прогон открыл все обязательные ресурсы, кроме внешне недоступных x.com и ntc.party. Discord voice/stream требует авторизованной сессии и в этом цикле не проверен. [TLS-HTTP-STATUS](#tls-http-status) закрыт частично: полный 401/403/407/429/5xx на direct path получает 10-минутный отдых вместо 15-секундного цикла; проверка candidate path для 4xx остаётся открытой. [Результаты](evidence.md#ev-cls-18)

**Продолжение 11 декабря.** Добавлен мост старого `cluster_id` для обновления без очистки каталога, сохранение групп без копии наблюдений (-9 % выделений и -3…4 % времени записи на aarch64), `LocalAddress` для loopback/unspecified и различение `Replied`/`Closed` в hello-ack. Сводная сборка `r2o-20261211-audit2` развёрнута; три прогона матрицы и контроль после перезапуска попали во внешнюю деградацию с 30-секундными тайм-аутами на ресурсах, которые проходили раньше, при CPU 3 % и NFQUEUE без drops. Поэтому матрица не используется как доказательство регрессии; юнит- и сокетные тесты прошли. [CLS-19](evidence.md#ev-cls-19) · [CLS-20](evidence.md#ev-cls-20) · [CLS-21](evidence.md#ev-cls-21)

<a id="disc-verdict-fallback"></a>

#### DISC-VERDICT-FALLBACK · Ограничение перебора по вердикту реализовано

`Address`, `Response`, `Unreachable`, `Clear`, `NoQuic` и `LocalAddress` больше не запускают generic `FallbackQueue`: `content_bypass_allowed` вычисляется из вердикта (`r2o_discovery_content_bypass_allowed`, `main.rs:30109`), а блок fallback (`main.rs:24854-24857`) требует этот флаг. Для терминальных вердиктов остаётся адресное действие или пауза. Юнит-тест `tests::content_bypass_gate_rejects_terminal_verdicts` на aarch64 прошёл. [Fallback](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L24854) · [Предикат](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L30109) · [CLS-01](evidence.md#ev-cls-01) · [CLS-18](evidence.md#ev-cls-18)

<a id="disc-cluster-reuse"></a>

#### DISC-CLUSTER-REUSE · Выбор группы учитывает `cluster_id`

`matching_domain_group` теперь заполняет `cluster_id` через `cluster_id_for_endpoint` (`main.rs:6470-6502`); `GroupKey::fits` (`catalog.rs:411-441`) по-прежнему считает 0 wildcard для старого каталога. Группа cluster7 больше не совпадает с целью cluster8, если у цели есть собственный ненулевой кластер. Тест `groups::tests::cluster_scopes_group_votes_and_zero_is_wildcard` прошёл. Это уточняет статус [DISC-GROUP-CLUSTER](#disc-group-cluster): голосование и выбор теперь используют одну область. [Ключ выбора](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6470) · [fits](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L427) · [CLS-03](evidence.md#ev-cls-03) · [CLS-18](evidence.md#ev-cls-18)

**Уточнение 11 декабря.** Коммит `40b5904` нормализовал форму в `cluster_id_for_endpoint`, но каталог, записанный предыдущей сборкой, хранит старый ID, вычисленный по raw-форме. При загрузке группы пересобираются из наблюдений и старый ID не пересчитывался, поэтому группа могла не найтись на первом SYN после обновления без очистки. Добавлено необязательное поле `cluster_id_legacy` и мост в `GroupKey::fits`: новая цель принимает старый ID только той же подсети и профиля, соседняя подсеть — нет. Тесты `catalog::legacy_cluster_id_bridges_old_context_records_without_cross_subnet_leak` и `catalog::restored_old_cluster_group_matches_same_subnet_but_not_neighbour` прошли на aarch64. Живая проверка: синтетический каталог с тремя наблюдениями `*.example.org` и старым ID `1556848046` загружен без очистки, `knowledge.groups` стал `1` с этими тремя evidence; после проверки возвращён реальный каталог. [CLS-19](evidence.md#ev-cls-19)

<a id="disc-single-proof"></a>

#### DISC-SINGLE-PROOF · Уровень зависит от происхождения подтверждения

**Историческое поведение до 11 декабря.** В исходной проверке новая привязка всегда получала `level: 3` (`discovery.rs:1925-1941`). Подтверждение выходит по первому `Verified` (`main.rs:13680-13685`), а `r2o_confirm_discovery_outcome` принимает один полный `Application` (`main.rs:11832-11843`). Существующие `R2O_DISCOVERY_CANDIDATE_VERIFY_RETRIES` и `verified_by` не требуют второго независимого успеха. Для «через раз» и ложного 403 это слишком сильная уверенность; критерий — предварительный level 2 до второго успеха или клиентского подтверждения. [Подтверждение](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L12355) · [Привязка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/discovery.rs#L2108) · [CLS-04](evidence.md#ev-cls-04)

**Реализовано 11 декабря.** Новая probe-привязка создаётся с `level: 2`; второе подтверждение поднимает её до `level: 3`. `has_usable_binding`/`has_usable_profile_binding` не считают уровни 1/2 пригодными, поэтому предварительная привязка не подавляет поиск и не применяется как сильная. Клиентский вход (`input=1`) и `verified_by=2` сразу дают `level: 3`; replay-only (`verified_by=6`) остаётся предварительным и в безымянной коробке удаляется при одном успехе. Все 89 `discovery::tests` прошли на aarch64, включая `provisional_binding_promotes_after_second_confirmation`. [CLS-24](evidence.md#ev-cls-24)

**Быстрый путь 11 декабря (p04k).** Точная привязка уровня 2 снова применяется к первому SYN и ставится в runtime, если для той же формы и профиля нет сильной привязки; уровень доказательства при этом не повышается. Если точная привязка подтверждена только повторным рукопожатием, Discovery предпочитает общий план с большим числом независимых целей. Неизвестный TCP-профиль цели больше не отбрасывает известную привязку. Пользователь подтвердил на p04k быструю загрузку и буферизацию YouTube. [CLS-28](evidence.md#ev-cls-28)

<a id="disc-props-gate"></a>

#### DISC-PROPS-GATE · Вопросы о свойствах разрешены при доступном raw

`props_eligible` больше не требует `!search_owned` (`main.rs:31688-31691`): при `Opaque`, TCP и отсутствии измеренного плеча property-вопросы разрешены и при доступном raw. Это даёт шанс синтезировать план за 5 вопросов + 1 кандидат вместо 49-плечевой лестницы. Изменение проверено общей матрицей (probes 691 → 390); отдельный счётчик property-проб пока не добавлен. [Гейт](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L31688) · [CLS-05](evidence.md#ev-cls-05) · [CLS-18](evidence.md#ev-cls-18)

<a id="cls-secondary"></a>

#### Второй уровень

| ID | Находка | Статус |
|---|---|---|
| <a id="disc-transport-local"></a> **DISC-TRANSPORT-LOCAL** | `dial_probe_target_mode` заворачивает локальные `ENETUNREACH`/`EMFILE`/`EACCES` в `Transport`, классификатор ставит `Unreachable`. Разделены `NoRoute`/`Local`/`Transport`; `LocalFailure` не запускает поиск и 15-секундный повтор. [CLS-07](evidence.md#ev-cls-07) | реализовано 11.12, проверено на p04g |
| <a id="disc-fallback-ladder"></a> **DISC-FALLBACK-LADDER** | Очередь допускала до 53 индексов (4 chunk + 49 не-chunk) и запускалась без ранней остановки. Решение: не удалять, а оставить fast 8 и deep 8–12 только для `Opaque`/`Inconclusive` после property/рецепта. Реализовано 11.12: запасной перебор ограничен 8 быстрыми и 8 deep (16), а полный ответ TLS на полный ClientHello завершает поиск прямым путём. Чистая серия b48de73 дала YouTube/Discord/x.com 2/3, Rutracker и Facebook 1/3; холодный первый SYN закрыт зональным выбором в p06m. [Раздел 11 отчёта](classification-plan-selection-2026-12-10.md#cls-fallback49) · [CLS-17](evidence.md#ev-cls-17) · [CLS-30](evidence.md#ev-cls-30) | реализовано 11.12; серия p06m принята: Rutracker 2/3, Facebook 3/3 |
| <a id="disc-fallback-cost"></a> **DISC-FALLBACK-COST** | Полный запасной перебор до 49 плеч в p06q увеличил первый холодный прогон до 1264 проб против 328 в p06l, не добавив подтверждённого обязательного ресурса. Решение: deep-режим откатан до 16 плеч, исправление тайм-аута семейной пробы сохранено. [CLS-35](evidence.md#ev-cls-35) | откатано 12.12; cold с IPv4-предпочтением 819/1362/1588, 49 плеч не подтверждены |
| <a id="disc-cold-syn-order"></a> **DISC-COLD-SYN-ORDER** | На пустом каталоге первый SYN-кандидат fake-badsum иногда даёт `ERR_SSL_PROTOCOL_ERROR` (Discord/x.com), а pad64/decoy/seqshift/fake-between чинят одни цели и ломают другие (YouTube или Meta). Один универсальный первый кандидат не подтверждён; нужен адаптивный выбор по зоне/адресу, а не перестановка общей лестницы. [CLS-30](evidence.md#ev-cls-30) · [CLS-32](evidence.md#ev-cls-32) | реализовано 12.12, серия p06m принята: Rutracker 2/3, остальные обязательные 3/3, ntc.party — DNS-политика, отложено по решению пользователя, см. DISC-DNS-ENDPOINT |
| <a id="disc-ru-direct"></a> **DISC-RU-DIRECT** | После сбоя прямого HTTPS российская цель могла вернуться в подбор. В `717272a` исключения по имени и IP проверяются до замера, при переносе и сохранении плана. Строгий пропуск РФ включён по умолчанию. [Первоначальная проверка CLS-33](evidence.md#ev-cls-33) · [Привязки и исключения](evidence.md#ev-exclusions-1214) | Проверено на ПК 14.12. Повторная полевая проверка открыта. |
| <a id="disc-saved-address-silent"></a> **DISC-SAVED-ADDRESS-SILENT** | При молчании нейтрального ACK на сохранённом адресе Discovery завершался без триггерных проб, хотя TCP-данные могли срезаться. Решение: `Silent` больше не терминален, запускается полный подбор; при отсутствии плана адрес учитывается как отказавший. [CLS-34](evidence.md#ev-cls-34) | реализовано 12.12, проверено на p06n |
| <a id="disc-dns-policy"></a> **DISC-DNS-POLICY** | `127.0.0.1`/`0.0.0.0` теперь дают `LocalAddress` без TCP-проб и повтора 15 с; тест на оба адреса прошёл. [CLS-08](evidence.md#ev-cls-08) | реализовано 11.12, проверено |
| <a id="disc-dns-endpoint"></a> **DISC-DNS-ENDPOINT** | Политика Cloudflare Gateway может вернуть для имени посторонний адрес, хотя каталог уже содержит проверенный endpoint. TCP-план не меняет адрес назначения: `ntc.party` с `203.0.113.48` отдаёт 200, с policy-адресом `203.0.113.49` — сброс. Нужен локальный pin проверенного endpoint (по образцу Meta DNS) или allow в Gateway; до решения имя остаётся недоступным. [CLS-35](evidence.md#ev-cls-35) | отложено 12.12 по решению пользователя: `ntc.party` и `ru-board` исключены из текущей приёмки как внешние DNS/TLS-ограничения |
| <a id="disc-ipv6-preference"></a> **DISC-IPV6-PREFERENCE** | На dual-stack браузер выбирает AAAA для Instagram, Facebook и Rutracker и получает `ERR_CONNECTION_RESET`/тайм-аут, хотя IPv4 отдаёт 200; с `--disable-ipv6` оба логина проходят. В каталоге для этих имён есть только IPv4-привязки. Нужно учить IPv6-endpoint и план или явно предпочитать IPv4 для имён без IPv6-доказательства. [CLS-36](evidence.md#ev-cls-36) | OpenWrt DNS-путь проверен 12.12: `dnsproxy.global.ipv6_disabled=1`, холодная серия 3/3, post-restart 3/3. В `main` добавлен общий p06s `R2O_IPV4_PREFERENCE=1` (ранний preflight отбрасывает IPv6 SYN при A-ответе); сам drop и Keenetic требуют проверки по [чеклисту](ipv4-preference-verification-2026-12-12.md). `ndmc` публикует только IPv4, глобального AAAA-фильтра в R2O нет |
| <a id="disc-address-clear"></a> **DISC-ADDRESS-CLEAR** | Адресный `Clear` возвращается до HTTP/объёма (исходный срез от 10 декабря), сертификат и ALPN не проверяются. [CLS-09](evidence.md#ev-cls-09) | открыта |
| <a id="disc-control-single"></a> **DISC-CONTROL-SINGLE** | Одно контрольное имя `disk.rzd.ru`, в full-семантике достаточно одного прохода. [CLS-10](evidence.md#ev-cls-10) | открыта |
| <a id="disc-quic-initial"></a> **DISC-QUIC-INITIAL** | При ответе VN и молчании Initial возможен `NoQuic`. Причину молчания нужно устанавливать по трассе и повторным проверкам. [CLS-11](evidence.md#ev-cls-11) | открыта; ложное «Initial молчит» из-за ответов вне NFQUEUE устранено |
| <a id="disc-quic-handshake-stall"></a> **DISC-QUIC-HANDSHAKE-STALL** | Initial отвечает, но рукопожатие не завершается. Два прямых HTTP/3-опыта, затем совместимые подтверждённые рецепты каталога, затем подбор; для этой ветки нужен полный HTTP/3-ответ без пропусков и точный APPLIED. [CLS-31](evidence.md#ev-cls-31) | реализовано 12.12, проверено юнит/сборка; поле открыто |
| <a id="disc-negative-proof"></a> **DISC-NEGATIVE-PROOF** | Проверялось 7-дневное подавление плана после `no-server-response`; `HttpSearchOutcome.evidence` идёт только в диагностику, история `Outcomes` не меняется. Гипотеза отклонена. [CLS-12](evidence.md#ev-cls-12) | отклонена |
| <a id="tls-clear-confirm"></a> **TLS-CLEAR-CONFIRM** | `confirm_clear` есть, но production его не включает; `Clear` — только 3/3. [CLS-13](evidence.md#ev-cls-13) | открыта |
| <a id="disc-binding-address"></a> **DISC-BINDING-ADDRESS** | У именной привязки есть `endpoint`, однако адрес не входит в ключ совпадения при обновлении записи. Проверяйте фактический IP, профиль и семейство при смене адреса. [CLS-14](evidence.md#ev-cls-14) | открыта |
| <a id="disc-cluster-migration"></a> **DISC-CLUSTER-MIGRATION** | После `40b5904` старый `cluster_id` контекстной формы не пересчитывался при загрузке; группа могла потеряться на первом SYN. Добавлен `cluster_id_legacy` только для той же подсети и профиля. [CLS-19](evidence.md#ev-cls-19) | реализовано 11.12, проверено |
| <a id="disc-catalog-copy"></a> **DISC-CATALOG-COPY** | До исправления сохранение и пересборка дважды копировали наблюдения `DomainState`. Группы пересобираются по ссылкам без изменения формата: на aarch64 выделения -9 %, время записи -3…4 %, пик RSS без изменений. [CLS-20](evidence.md#ev-cls-20) | реализовано 11.12, проверено aarch64 |
| <a id="disc-healthy-replay"></a> **DISC-HEALTHY-REPLAY** | Одиночный replay handshake в безымянной коробке закреплял здоровый домен в обходе. Такие привязки удаляются при загрузке и при повторном replay без второго подтверждения; домены не хардкодятся. [CLS-25](evidence.md#ev-cls-25) | реализовано 11.12, проверено |

#### Открытые находки: причины

- **DISC-IPV6-PREFERENCE / OpenWrt и Keenetic** — на OpenWrt измеряли фильтрацию AAAA самим dnsproxy. В `a98a26a` флаг `R2O_IPV4_PREFERENCE` управляет решением для IPv6 SYN в ранней проверке TCP 443. В [чек-листе](ipv4-preference-verification-2026-12-12.md) описано, как отличить эти случаи.
- **DISC-ADDRESS-CLEAR** — адресный `Clear` возвращается до HTTP/объёма и сертификата. Изменение затрагивает семантику адресного отказа и уже приводило к ухудшению матрицы; нужен отдельный A/B с адресным переключением.
- **DISC-CONTROL-SINGLE** — используется одно контрольное имя `disk.rzd.ru`; для full-семантики нужен второй контроль и полевой прогон. Низкий приоритет относительно рабочей матрицы.
- **DISC-QUIC-INITIAL** — ложное «Initial молчит» из-за ответов вне NFQUEUE устранено; оставшаяся часть требует полевого QUIC-замера с видимостью Initial/ответа.
- **DISC-QUIC-HANDSHAKE-STALL** — с `59970f6` после успешного прямого HTTP/3 без ECH новый клиентский Initial с предложением ECH допускает [одну досрочную проверку](evidence.md#ev-client-rechecks-1227). Для полевой приёмки нужны полный HTTP/3-ответ без пропусков и точное подтверждение исполнения плана.
- **TLS-CLEAR-CONFIRM** — `confirm_clear` есть, но production его не включает; нужен критерий 3/3 и оценка риска ложного Clear.
- **DISC-BINDING-ADDRESS** — name-привязка хранит endpoint, но не IP/кластер; план всё ещё применяется ко всем адресам имени. Нужна ограниченная область привязки и A/B.
- **DISC-DNS-ENDPOINT / ru-board** — ранее фиксировались внешние ответы DNS-политики и отдельный сбой TLS. В `59970f6` для HTTP/80 проверяется и вариант с явным закрытием после полного ответа. Влияние на открытие форума через R2O требует [полевой проверки](evidence.md#ev-client-rechecks-1227).

<a id="disc-generic"></a>

### DISC-GENERIC · Перенос между независимыми сервисами

`matching_generic_recovery_candidates` фильтрует протокол, семейство, профиль, уровень доказательства и корневой путь. Затем он ранжирует план по числу разных целей и числу успехов. Совпадение регистрируемой зоны или роли для этого fallback не обязательно. Критерии проверки — число лишних проб, доля отвергнутых переносов и независимый прикладной исход новой цели. Порядок переноса sibling и группы описан в [DISC-GROUP](#disc-group). [Generic-кандидаты](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6885) · [W2 №9](evidence.md#ev-w2-30)

<a id="tg-wss-fingerprint"></a>

### TG-WSS-FINGERPRINT · Профиль TLS исходящего WSS Telegram

**Реализовано 25.12.2026 (частично).** В `verifying_rustls_config` порядок шифров приведён к браузерному: TLS 1.3 `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`, затем TLS 1.2 `ECDHE-ECDSA/RSA`; общий `ClientConfig` по-прежнему используется в `ws_client` и `cf_h2`. Профиль измерен локальным перехватом ClientHello: WSS-соединение R2O даёт JA4 `t13d101000_61a7ad8aa9b6_256757383079` (10 шифров, 10 расширений, без ALPN), CF H2 добавляет ALPN `h2`. Это не полный отпечаток Chrome 131: rustls не отправляет GREASE и полный набор браузерных расширений, поэтому при блокировке именно rustls-JA4 понадобится отдельный TLS-стек. Подтверждённого блокирования WSS по этому отпечатку нет; вопрос наблюдения в поле сохраняется. [Клиент WSS](../../crates/r2o-telegram/src/ws_client.rs) · [Разбиение ClientHello](../../vendor/tg-ws-proxy-rs/src/tls_split.rs) · [W2 №7](evidence.md#ev-w2-28) · [Замер](evidence.md#ev-tg-wss-fingerprint)

<a id="tg-media-stall"></a>

### TG-MEDIA-STALL · Пауза передачи медиа через CF

**Реализовано 25.12.2026.** В Worker-туннеле после порога `TG_CF_WORKER_CHUNK_BYTES` (порог переоткрытия; `0` выключает, с 26.12.2026 это значение по умолчанию) WSS переоткрывается на границе пакета MTProto: клиентские шифры и трекер границ сохраняются, недописанные байты переносятся в новое соединение, клиентский TCP остаётся открытым. Для Worker-туннеля предел простоя медиа сокращён с 20 до 6 с (`WORKER_MEDIA_RESPONSE_TIMEOUT`), чтобы заморозка быстрее освобождала маршрут. Переоткрытие действует только для Worker-туннеля (CF Proxy/H2 идут своими маршрутами). Проверено модульным тестом вендора `worker_tunnel_reopens_at_mtproto_packet_boundary` (включая upload и download через два WSS-соединения). Полевой лог 25.12.2026 после `a4ead41` показал, что на медиа переоткрытие почти не срабатывало: `TunnelPacketTracker` терял три байта расширенного заголовка Abridged (`0x7f`), из-за чего разбор границ сбивался, а сессии закрывались по `Stalled`. Исправлено чтением заголовка циклом и тестом `tunnel_packet_tracker_reads_extended_abridged_header_in_one_fragment`. Полевая загрузка файла 3,5 МБ на реальном Android/ПК и роутере остаётся обязательной. [Тайм-аут и телеметрия](../../crates/r2o-telegram/src/upstream.rs) · [Трекинг пакетов](../../vendor/tg-ws-proxy-rs/src/proxy.rs) · [W2 №8](evidence.md#ev-w2-29) · [Проверка](evidence.md#ev-tg-media-stall-impl)

**Полевой лог 26.12.2026.** На роутере пользователя после `6c5ac83` (два Worker Custom Domain: `durovws` и добавленный `durovsw`) переоткрытие Worker начало срабатывать, но из 100 закрытых сессий 29 закрылись `Stalled`, 4 — `ReconnectUnavailable`; 65 сессий содержали переоткрытие, один клиентский порт открывал 10–15 Worker-WSS за несколько секунд, а CF Proxy за то же время стабильно передавал 66–68 МБ. Причины: порог 6144 применялся и к обычным DC-сессиям, каждый разрез терял ответы MTProto в полёте и занимал около 0,4 с на новое TLS/WebSocket-соединение; `Policy::reconnect_ws` вызывал полный `Route::connect` и при охлаждённом Worker уходил в CF Proxy, формат кадров которого не подходит для туннеля, возвращая `ReconnectUnavailable`; после срыва медиа-Worker новые медиа-сессии DC снова перебирали Worker-домены вместо стабильного CF Proxy; HTTP/2-запросы `/api` обрывались по 8-секундному ожиданию заголовков, хотя Telegram держит POST открытым до появления ответа. Исправлено: `TG_CF_WORKER_CHUNK_BYTES` по умолчанию `0` (порог остаётся опцией для сетей с заморозкой 16 КиБ); `Route::reconnect_worker_ws` переоткрывает только Worker; после срыва медиа-сессии Worker DC на 6 часов переходит к CF Proxy первым, Worker остаётся резервом (флаг снимается подтверждённым медиа-ответом Worker или сменой сети); ожидание заголовков `POST /api` — 60 с, общий предел запроса — 65 с, а закрытие клиента сразу освобождает слот HTTP/2. [CF H2](../../crates/r2o-telegram/src/cf_h2.rs) · [Маршруты](../../crates/r2o-telegram/src/routing.rs) · [Проверка](evidence.md#ev-tg-worker-media-h2-headers-1226)

<a id="tg-ws-proxy-291"></a>

### TG-WS-PROXY-291 · Обновление встроенного движка Telegram до tg-ws-proxy-rs 2.9.1

**Реализовано 25.12.2026.** Вендор `vendor/tg-ws-proxy-rs` обновлён с 2.8.2 (06.12.2026) до 2.9.1 (23.12.2026, commit `fb764f716504a876b72adb38abd7bacbc117c590`) с сохранением интеграции R2O: `RouterPolicy`, REDIRECT-вход, наблюдатели `WsObserver`/`TcpObserver`, `embedded_defaults`. Перенесены буферы релея с ростом с 1 КиБ, освобождение состояния установления соединения, ленивая отправка MTProto-пакетов через `MsgSplitter::packets()` без накопления всех частей кадра, `AbortOnDrop` для задачи выгрузки, общий `bridge_relay`, исправления пула и FakeTLS upstream. В R2O-копии `ws_client.rs` TLS/WebSocket-апгрейд вынесен в `Box::pin` внутри тайм-аута. Пул (`pool_size = 0`) и входящий FakeTLS в R2O не используются, поэтому их изменения на текущий тракт не влияют. Проверки: `cargo check --offline --workspace --all-targets --target x86_64-unknown-linux-musl` и `cargo check --offline --target aarch64-unknown-linux-musl -p r2o-telegram --all-targets` с `--cfg aes_armv8` — успешно; тесты вендора компилируются под Linux musl; полный прогон unit-тестов вендора на Windows-хосте: `108 passed, 0 failed` (сетевой тайминг-тест переведён на детерминированный локальный адрес). [Аудит](tg-ws-proxy-2026-12-25.md) · [Результаты](evidence.md#ev-tg-ws-proxy-291) · [Исходники вендора](../../vendor/tg-ws-proxy-rs/R2O.md)

**Закрыто 25.12.2026.** `tungstenite`/`tokio-tungstenite` подняты до 0.30.0 с явным `read_buffer_size` 8 КиБ; R2O-копия `splitter.rs` переведена на ленивый `packets()` и `reserve_exact`. Patch-версии зависимостей обновлены в `Cargo.lock`, `.cargo/vendor` и локальном патче `vendor/rustls`: `tokio 1.55.0`, `tokio-rustls 0.26.6`, `h2 0.4.21`, `rustls 0.23.49` (с перенесёнными R2O-патчами), `rustls-webpki 0.103.17`, `rustls-pki-types 1.16.0`, `socket2 0.6.7`, `bytes 1.12.2`, `futures-util` и компоненты `0.3.34`, `tracing 0.1.45`, `tracing-core 0.1.37`, `tracing-attributes 0.1.32`, `tracing-subscriber 0.3.24`, `mio 1.2.6`, `libc 0.2.192`, `syn 3.0.6`; `THIRD_PARTY_NOTICES.md` обновлён. Legacy-путь удалён: `server.rs` стал тонкой обёрткой над `upstream::run_with_listen` (встроенный движок), `transparent_proxy.rs` содержит только общую политику `resolve_intercept`/`dc_candidate_for_unmapped`, `bridge.rs` — только константы и трекеры `ResponseProgress`/`PayloadActivity`. В release-профиле для `r2o-telegram` и `tg-ws-proxy-rs` включён `opt-level = 3` (как у upstream); полевой A/B размера ELF/RSS/пропускной способности на ARM64/MIPSEL и реальных Android/ПК/роутерах требует оборудования и остаётся незакрытым в этом окружении. Комментарии в коде переведены на русский: полностью в `crates/r2o-telegram` и в `vendor/tg-ws-proxy-rs`, в остальных крейтах остались только технические ссылки/блоки кода. Полный прогон библиотечных тестов вендора: `108 passed, 0 failed` (тайминг-тест исправлен на детерминированный локальный адрес). [Аудит](tg-ws-proxy-2026-12-25.md) · [Результаты](evidence.md#ev-tg-ws-proxy-291) · [Исходники вендора](../../vendor/tg-ws-proxy-rs/R2O.md)

<a id="tg-ws-rkn-bypass"></a>

### TG-WS-RKN-BYPASS · Приёмы обхода блокировок РКН в TG WS Proxy и смежных проектах

**Изучено 25.12.2026.** Разобраны `Flowseal/tg-ws-proxy`, `valnesfjord/tg-ws-proxy-rs`, `Nekogram/WSProxy`, Android-порты (`requiemxdxd`, `Mirrly`, `Alexingin`, `Derigava`), Go-порт, а также материалы Wiki по WSS/Telegram, FakeTLS/JA4, белым спискам, блокам VPS и OlcRTC/WEB-прокси. [Полный отчёт](tg-ws-rkn-bypass-2026-12-25.md) · [Результаты](evidence.md#ev-tg-ws-rkn-bypass).

**Реализовано 25.12.2026.** R2O применяет Cloudflare-only лестницу Worker → CF Proxy WS/H2 (прямые TCP и прямой веб-релей Telegram сознательно отключены приоритетом «только CF Proxy/Worker»), apex-SNI зоны при Host `kwsN.<zone>` (обход фильтра `kwsN` с 16.11.2026; при HTTP 403 на apex-SNI, например из-за Worker Custom Domain на apex, автоматически повторяет подключение с SNI `kwsN.<zone>` и запоминает зону), сырой DC в CF Proxy (`kws203`), `CF_TRANSPORT=auto` с гонкой TLS/plain:80, DoH по прямым IP и список доменов Flowseal с запасным набором, до 8 Worker-доменов, правила кадров 64 байта/один пакет, stall-сторож первого ответа. Дополнительно внедрены: (1) необязательное переоткрытие Worker-туннеля на границе MTProto-пакета (`TG_CF_WORKER_CHUNK_BYTES`, с 26.12.2026 по умолчанию выключено) и сокращённый 6-секундный stall-сторож Worker; (2) разбиение ClientHello (`TG_CF_TLS_SPLIT=auto/record/sni/header2b/off`, по умолчанию `auto`) для TLS к Cloudflare в WSS и HTTP/2; (3) браузерный порядок шифров rustls и измеренный JA4; (4) документация Worker на своём домене (Custom Domain), границ WSS (UDP-звонки, белые списки, CDN-редиректы) и новые параметры в `S99r2o`/панели; (5) пропускная способность HTTP/2 `/api` повышена до 8 одновременных запросов на соединение с окнами 256 КиБ на поток и 1 МиБ на соединение (малый резерв 64 КиБ при нехватке памяти); (6) после срыва медиа-туннеля Worker новые медиа-сессии этого DC сначала идут через CF Proxy, Worker остаётся резервом, а ожидание заголовков `POST /api` увеличено до 60 с. Прямой `kwsN.web.telegram.org` и прямой TCP в R2O не добавляются: при блокировке Cloudflare остаются WARP/VPN/MTProxy/внешний транспорт. [Полный отчёт](tg-ws-rkn-bypass-2026-12-25.md) · [Результаты](evidence.md#ev-tg-ws-rkn-bypass) · [Полевой 403 apex-SNI](evidence.md#ev-tg-cf-apex-sni-1225) · [Замеры скорости](evidence.md#ev-tg-cf-h2-speed-1225).

<a id="status-partial"></a>

## Частично реализовано

<a id="tls-client-proof"></a>

### TLS-CLIENT-PROOF · Снимок браузерного ClientHello и доказательство от клиента

Есть специализированная ветка повторения снятого ECH ClientHello с `r2o_verify_tls_replayed_client_hello` и уровнем рукопожатия. Другие кандидаты продолжают использовать штатный активный verifier. Полный HTTPS-обмен локального verifier и результат исходной клиентской сессии имеют самостоятельные уровни доказательств. Для закрытия находки нужен контролируемый тест, где выбор зависит от браузерного профиля, и сравнение `verified_by` с результатом реального клиента. [Ветка replay](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L13311) · [W2 №1](evidence.md#ev-w2-22) · [Результаты ECH](evidence.md#ev-w1-37)

<a id="disc-ipv6"></a>

### DISC-IPV6 · Адресное применение IPv6

Ограничение старого `find_family` всё ещё в коде, но по нему нельзя судить обо всех IPv6-путях. Пакетный поиск через `find_target` принимает адрес и семейство, а точные адресные пробы IPv4/IPv6 имеют тесты. Покрытие старой обёртки и полного LAN-цикла с холодным каталогом различается. Приёмка требует отдельного IPv6-потока с проверкой адреса и порта, записи привязки и повторного полного ответа после перезапуска. [Пакетный поиск](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/control.rs#L1028) · [Ограниченная обёртка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/control.rs#L3228) · [W1 №5](evidence.md#ev-w1-11) · [Сценарии IPv6](evidence.md#ev-pl-11)

<a id="disc-discord-role"></a>

### DISC-DISCORD-ROLE · Updates, API, Gateway, voice и stream

**Уточнение платформы.** В [CLS-38](evidence.md#ev-discord-stream-38) и [CLS-39](evidence.md#ev-discord-voice-39) использован Cudy WBR3000UAX v1 с OpenWrt 25.12.6. Изменения `655ef36` и `a9d8921` относятся к ранней обработке соединения и первым пакетам Discovery. Для приёмки нужны фактические голос и стрим, включая обратное направление.

У Gateway и голосового WebSocket есть отдельные прикладные проверки, у голосовых endpoint — отдельный подбор. Обычный семейный поиск сохраняет перенос по совпадению марки сервиса между `discord.com` и `discord.gg`, поэтому различение всех ролей зависит от пути. Приёмка должна охватывать обновления, API, Gateway и авторизованный голос с двусторонним обменом, а также стрим отдельно. [Проверка WebSocket](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/fetch.rs#L2527) · [Семейный выбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L7385) · [W1 №7](evidence.md#ev-w1-13) · [Проверка активного медиапотока](evidence.md#ev-w1-28)

**Полевой тест 12 декабря.** После очистки каталога новый голосовой поток Discord не получал ответов, но старый поток к тому же серверу имел ответы. Проверка доступности сравнивала только клиентский IP и сервер, поэтому ошибочно считала новый поток рабочим и не ставила временный план. Исправление сверяет ещё и клиентский порт. В холодном прогоне временный план после этого установился, однако видео появилось примерно через 1–2 минуты: отдельного плана `rtc-1.example.org` в пустом каталоге не было. Добавлен перенос подтверждённого Discord media-плана между обычной формой TLS 1.3 и ECH; юнит-тест проходит. Браузерный запрос к `rtc-1.example.org` после удаления точной привязки получил HTTP 520, то есть TLS прошёл, но это ещё не доказывает сокращение холодного Discord-стрима. Тёплый каталог открывает стрим сразу; полевая проверка моста остаётся. [CLS-37](evidence.md#ev-discord-client-flow)

**Полевой тест 14 декабря.** Холодный Go Live занимал 60,2 с, затем 34,9 с: первый SYN к `*.discord.media` на 443 перехватывался ранним TCP-preflight без установки плана, а discovery-only план для стримового UDP ставился только после первого Discovery и не покрывал первый пакет нового endpoint. Теперь SYN RTC-узлов сразу получает подтверждённый медиаплан, а для клиента с голосовым потоком 50000–50099 заранее держится дикая discovery-only привязка на стримовых портах 19294–19344; повторные Discovery тоже переприменяют план. В полевом прогоне 14 декабря после `clear-found` время от нажатия Go Live до первого RTP составило 1 794,4 мс, IP Discovery занял 66,3 мс, оба RTC WebSocket открылись штатно, чёрного экрана у зрителя не было. [CLS-38](evidence.md#ev-discord-stream-38)

**Полевой тест 14 декабря: вход в голос.** Вход в голосовой канал на холодном каталоге раньше занимал около 13,5 с: первый Discovery к `203.0.113.67:50001` уходил без плана, ТСПУ помечал поток, и клиент ждал 10-секундный таймаут перед переподключением. Теперь клиент на IPv4 получает дикую discovery-only привязку по ClientHello `*.discord.media` ещё до первого UDP Discovery; она действует на точные запросы Discord IP Discovery на голосовых портах 50000–50099 и стримовых 19294–19344, продлевается при активном голосовом потоке и не затрагивает обычные STUN, RTP и другие порты. После ответа сервера сохраняется точная endpoint-привязка. В полевом прогоне на OpenWrt голосовой Discovery прошёл с первой попытки за 87 мс, состояние `connected` наступило через 211 мс после `identifying`; стрим подключился через 1 439 мс после нажатия Go Live. 10-секундных таймаутов и регрессии обычного voice join не было, пользователь подтвердил мгновенный вход. [CLS-39](evidence.md#ev-discord-voice-39)

**Полевой тест 15 декабря: SYN-пробы и поздний discovery-план.** После утреннего развёртывания вход в голос иногда снова ждал 10,5 с: обычный `HelloEvent` с SNI приходил с `tcp_client_is_low=None`, и дикая discovery-привязка не ставилась до первого UDP Discovery. Одновременно временные SYN-пробы именованных целей удалялись из датапата по ключу выбора кандидата вместо endpoint, таблица проб забивалась, новые SYN-пробы получали `ACK_NO_ROOM` (reason 2), и новый стримовый узел `c-fra21-a3c67ffd.discord.media:2096` не получал план, из-за чего стрим зависал и переподключался около 1,5 минуты. Исправлены `probe_host` для удаления проб, определение стороны потока при `tcp_client_is_low=None` и ранняя установка wildcard-плана по SYN к RTC WebSocket до ClientHello. После `S99r2o clear-found` 15 декабря все 61 endpoint-проба получили `ack ok`, случаев `ACK_NO_ROOM` нет; голосовой Discovery прошёл за 67 и 53 мс с первой попытки, стрим от `stream connection opening` до первого кадра — 714 мс (от `watch requested` 1 048 мс), 10-секундных таймаутов нет, пользователь подтвердил быструю загрузку. [CLS-40](evidence.md#ev-discord-syn-probe-40)

**Лабораторная проверка 18 декабря.** В ревизии `76524fc` смена SSRC на прежних UDP-портах открывает новый замер. Отдельно проверены поздний IP Discovery, непрерывные запросы STUN с разными ID и сохранение подтверждения после ответа. [Условия проверки](evidence.md#dec18-network). Полевой повтор входа в голос и Go Live остаётся открытым.

<a id="disc-fast-deep"></a>

### DISC-FAST-DEEP · Быстрая проверка, глубокий поиск и их наблюдаемость

Ранняя семейная проверка и отдельный preflight существуют. Предложенная общая схема P1 с лимитом 10–12 проб, бюджетом 6–8 с, единым допуском deep-фазы по `Inconclusive` и пользовательскому потоку в таком виде не подтверждена. В текущих метриках есть `time_to_first_plan_ms` и показатели семейного и группового опыта. Исторический список дополнительно требовал `deep_search_rate`, `freeze_suspected`, `address_switch` и распределение числа проб. Для оценки сравнивайте первый план, фактическое количество проб и пользовательский ответ на том же каталоге. [Тип семейной проверки](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L10612) · [Текущие счётчики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17374) · [План P1](evidence.md#ev-w2-42)

<a id="disc-learned-scope"></a>

### DISC-LEARNED-SCOPE · Выученная связь разных суффиксов (E4)

`cluster_id` выделяет сетевой контекст по подсети и параметрам плана. Это реализованная часть предложения. Выбор разных суффиксов обычным семейным путём по-прежнему включает эвристику марки сервиса. Совместное доказательство по CNAME/NS, обратному DNS, отпечатку каталога и истории нового домена остаётся исследовательской частью E4. [Кластер по endpoint](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L462) · [Эвристика марки](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6859) · [E1–E6](evidence.md#ev-w2-45) · [S7](evidence.md#ev-w2-14)

<a id="plat-doh3"></a>

### PLAT-DOH3 · Маршрут системного DoH3 по UID

Backend проверяет применимость UID и отслеживает доступность маршрута. В истории есть приостановка lease при потере возможности nft и восстановление остатка TTL после её возвращения. Для legacy заявлено ограничение. Для закрытия нужна проверка системного DoH3 с реальным UID резолвера и обеими семьями IP. [DNS route backend](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform.rs#L861) · [F7](evidence.md#ev-pl-01) · [Полевые условия](evidence.md#ev-pl-09)

<a id="plat-rpdb"></a>

### PLAT-RPDB · Совместимость контекста LAN, зонда и raw

Стенд различил разные next hop при общем интерфейсе и проверил транзитный HTTP/3 с эквивалентным маршрутом. Для несовместимого или неизвестного контекста подтверждение локальной пробы не разносится на LAN. Произвольный ECMP, multi-WAN и физическое переключение WAN остаются отдельной приёмкой. [Маршрутизация](../../crates/r2o-datapath/src/r2o_route.rs) · [F9](evidence.md#ev-pl-01) · [HTTP/3 и RPDB](evidence.md#ev-pl-08)

В `65e7ff8` исправлена интерпретация журнала. Обнаруженный селектор RPDB сам по себе не означает пропуск. Эффективные метки политики, накопительные счётчики потоков и пакетов и причины пропуска пакетов на Keenetic показаны раздельно в журнале и `keenetic.route_scope`. Решение о маршруте осталось прежним. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="plat-dns-bootstrap"></a>

### PLAT-DNS-BOOTSTRAP · Системный DNS Keenetic при холодном старте

Адаптер читает DNS-конфигурацию, поддерживает числовой bootstrap и сохраняет действующий снимок при неполном ответе NDM. Поздние правки переиспользуют кэш и читают локальный RCI. Нужен полевой повтор с DNS только по именам, недоступным bootstrap и проверкой разных прошивок, включая время восстановления. [Адаптер Keenetic](../../crates/r2o-datapath/src/platform/keenetic.rs) · [RCI и тайм-ауты](https://github.com/t0fox/r2o/commit/4e90bc8) · [F12](evidence.md#ev-pl-01) · [Платформенные прогоны](evidence.md#ev-pl-10)

<a id="status-done"></a>

## Реализовано

<a id="mem-lifetime"></a>

### MEM-LIFETIME · Время жизни поисков, снимков и фонового DNS

Исправлено относительно `4e7d077` в `7ed7e13`, `e224fed` и `856e828`. При отказе и завершении поиска освобождаются временные данные. При повторном замере результат старой попытки удаляется отдельно от состояния продолжающейся задачи. Прямые проверки и подсказки для российских сайтов разделены. Кэши TCP и QUIC в datapath ограничены по времени и объёму. Системные запросы DNS Telegram удерживают слот до возврата из блокирующего вызова. В WARP параллельный запуск следующего DNS и зависание при закрытии H2 не воспроизвелись, добавлены проверки `4db8719`. [Результаты двух серий в QEMU](evidence.md#ev-runtime-lifetime)

<a id="panel-ui"></a>

### PANEL-UI · Навигация, формы и актуальность диагностики

Исправлено в `c7a3d5e` относительно `7ee6b34`. На телефоне поиск доступен в меню «Ещё», а ссылка «К содержимому» сохраняет раздел. В диалоге Workers запоздалый ответ больше не заменяет свежий список, при ошибке чтения сохранение заблокировано. При переходе в «Систему» через меню панель заново читает отчёт и сохраняет сообщение об отказе в управлении сбором после перерисовки. [Проверки панели](evidence.md#ev-panel-ui) · [Браузерный тест](../../crates/r2o-panel/tests/browser.cjs)

В `5a9c321` история CPU хранится в RAM процесса панели до пяти минут. Возврат вкладки загружает реальные отсчёты, граница запуска панели и пропуски не соединяются. Проверено на ПК, включая Chrome и QEMU MIPS BE. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

В `e717873` «Не трогать» различает домен и общий адрес. Импорт TXT сначала обновляет черновик. Карточки CPU и памяти сворачиваются независимо и сохраняют состояние. [Проверки панели и исключений](evidence.md#ev-exclusions-1214).

В `46fd3d0` устранены два воспроизведённых отказа `403` в режиме «Любые сети». Прокси мог убрать сведения о внешнем HTTPS или передать локальный адрес вместо имени панели. Проверены открытие панели, вход по ключу, команды без ключа и повторное закрытие доступа. Полевой прогон через KeenDNS остаётся открытым. [Проверки](evidence.md#ev-panel-keendns)

В `b09a466` в карточке исключений видны количество и тип правил, адреса и комментарии. Поиск и постраничный просмотр работают по всему черновику. Для правок одной записи и импорта TXT используется та же проверка списка на роутере. В «Системе» уточнены условия доступа через VPN и прокси. [Проверки редактора](evidence.md#ev-panel-rule-editor)

В `c33fd06` смена способа входа из LAN сохраняет режим «Доступ из любых сетей». При его отключении прежний ключ теряет силу, а браузер получает подсказку для восстановления доступа. Для ранее настроенного пароля KeenDNS локальный прокси может передать сохранённое имя при замене `Host`. На ПК проверены оба перехода и отказ после отключения. [Проверки доступа](evidence.md#ev-panel-login-change)

В `34631bd` панель исправляет права доверенной копии при чтении, показывает разницу между окончанием сеанса и закрытым доступом и позволяет восстановить вход из терминала. В `7ee6c0f` менеджер распознаёт штатный запрос авторизации при проверке обновления. Проверено на ПК. Причина отказа на конкретном роутере остаётся неподтверждённой. [Проверки восстановления](evidence.md#ev-panel-access-repair)

В `aa580bd` размер панели OpenWrt MIPSEL после исправления доступа вернулся в предел 1 100 000 байт. При объединении снимков панель сравнивает поля рецепта напрямую. Код чтения старого пароля KeenDNS остаётся в сборках с адаптером Keenetic. [Проверка размера и восстановления в QEMU](evidence.md#ev-panel-access-size).

В `ff82754` на Keenetic при обоих выключенных режимах встроенный прокси и отдельная частная подсеть VPN получают только обзор. Наличие явного списка VPN, ключа или отдельного пароля KeenDNS не даёт перейти к анонимному просмотру в обход этих проверок. В режиме «Доступ из любых сетей» смена заголовков прокси при том же адресе узла сохраняет сеанс. На ПК проверены HTTP и HTTPS, в QEMU проверены HTTP-запросы к панели. Для реального KeenDNS и SSTP [остаётся полевая проверка](evidence.md#ev-panel-monitor).

В `079a0bd` красный переключатель «Доступ из любых сетей» даёт полное управление панелью после выбранной проверки входа. Ограничение настроек доступа и токена RCI по локальной сети сохраняется при выключенном переключателе. С полного доступа можно перейти на список VPN одной записью. [Проверены](evidence.md#ev-panel-full-access) сохранение режима при ошибке, отзыв старых сеансов и возврат к просмотру.

В `8809e11` режим просмотра распространён на удалённые подключения по IP, DNS, через VPN и прокси на Keenetic и OpenWrt. При обоих выключенных переключателях ограничение по адресам для обзора снято. Активные списки, сеансы, права локальной сети и прежний пароль KeenDNS проверяются отдельно. Через уже доступный из интернета порт обзор виден без ключа. [Проверки и границы](evidence.md#ev-panel-remote-monitor).

В `1cb4fdb` полный доступ из любых сетей можно включить через `S99r2o panel-access`, когда в браузере доступен только обзор. После подтверждения Enter выдаёт новый ключ, ответ «нет» включает полное управление без ключа. Проверены смена способа входа и возврат к обзору на ПК и в QEMU. [Условия проверки SSH](evidence.md#ev-panel-ssh).

В `442eac9` в режиме «Только просмотр» видны версия запущенной панели и состояние Telegram-прокси. Для «Подключён» нужен ответ Telegram в активной сессии. Удалённый клиент не получает адреса и записи сессий. [Проверка обзора](evidence.md#ev-panel-monitor-telegram).

В `919e383` и `ad1af8c` панель читает `live4.catalog.json`, `live4.status.json` и legacy-снимок размером до 8 МиБ вместо 1 МиБ, удерживает оба семейных снимка в кэше до 48 МиБ и при отсутствующем, повреждённом или слишком большом каталоге без актуального last-good показывает свежий статус-обзор; каталог считается открытым только при наличии его содержимого в снимке. Компактные сборки панели используют `-Zfmt-debug=none`, чтобы уложиться в предел MIPSEL. В `269fb4c` объединённый контроллер останавливает второй семейный обработчик и завершается ошибкой при раннем выходе, ошибке или панике первого, поэтому служба перезапускает контроллер вместо сохранения живого PID без live-снимков. Проверено в Linux CI `52101667198` (attempt 2 после нестабильного постороннего теста), все 21 задания успешны; полевой проверки на Hopper KN-3811 нет. [Проверки](evidence.md#ev-panel-live-1227)

<a id="tls-multicut"></a>

### TLS-MULTICUT · Многоразрезный TCP-order и ECH

Присутствуют `MultiCutOrder`, формат `recipe_v2` и материализация под новый совместимый вход. План проверяет координаты разрезов, форму и область применения. Исторические тесты кодека до восьми разрезов и unit aarch64 подтверждают генерацию и сохранение ECH-рецепта. Полевая активация холодного ECH-триггера и переносимость между кластерами вынесены в [VERIFY-ECH](#verify-ech). [Кодек](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/tcp_order.rs#L26) · [W1 №1](evidence.md#ev-w1-07) · [Проверка кодека](evidence.md#ev-w1-24) · [Измеренный ECH](evidence.md#ev-w1-27) · [W2 сверка](evidence.md#ev-w2-34)

<a id="tls-prefix"></a>

### TLS-PREFIX · Ранний разрез TLS-записи по префиксу

`ClientHelloRecordSplit::at_prefix` используется в тракте TLS record. Есть тесты PQ-приветствия и ECH с видимым SNI или без него. Подтверждение разбора и сквозной эффект конкретного плана учитываются отдельно. [Разбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-core/src/tls.rs#L241) · [Пакетный тракт](../../crates/r2o-datapath/src/tls_record_runtime.rs) · [W1 №4](evidence.md#ev-w1-10) · [PQ-профиль](evidence.md#ev-w1-25) · [W2 сверка](evidence.md#ev-w2-35)

<a id="disc-group"></a>

### DISC-GROUP · Ранний SYN, точные привязки и групповой опыт

Находки S1–S7 сверены отдельно. Порядок приоритета текущей привязки и применимость нового плана проверяются по контексту конкретного потока.

| Идентификатор | Состояние механизма |
| --- | --- |
| <a id="disc-group-fast"></a> **DISC-GROUP-FAST** (S1) | Быстрая семейная фаза пробует один кандидат с ограниченным сроком до обычного поиска. Первый исторический A/B не доказал ускорения первого запроса. [Проверка](evidence.md#ev-w2-12) · [Семейный запуск](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L12618) |
| <a id="disc-group-sibling"></a> **DISC-GROUP-SIBLING** (S2) | Sibling-кандидат предусмотрен уже на SYN. Подтверждение на самом целевом имени влияет на ранг. Номера слотов относятся к соответствующей сборке. [Исходная находка](evidence.md#ev-w2-04) · [SYN-кандидат](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L16651) |
| <a id="disc-group-ttl"></a> **DISC-GROUP-TTL** (S3) | Метаданные endpoint→target живут до 600 с независимо от ограниченного времени хранения payload. Это не доказывает память фильтра по TCP-кортежу. [Замер и тест](evidence.md#ev-w2-12) · [TTL](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17747) |
| <a id="disc-group-exact"></a> **DISC-GROUP-EXACT** (S4) | Точная привязка известного имени приоритетна, но не закрывает перенос на другой хост с тем же адресом. `449fbf7` снял лишний прогон preflight для точной привязки. `8beec07` добавил раннюю установку плана, уже подтверждённого на целевом имени. [Лог A/B](evidence.md#ev-gt-05) · [Ранний выбор](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L10825) |
| <a id="disc-group-metrics"></a> **DISC-GROUP-METRICS** (S5) | В диагностике есть first-plan, пропущенные групповые и семейные пробы, fast-family и sibling. Время первого подтверждения и пользовательский ответ сравниваются раздельно. [Исходная находка](evidence.md#ev-w2-07) · [Итоговые счётчики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17374) |
| <a id="disc-group-prewarm"></a> **DISC-GROUP-PREWARM** (S6) | DNS-prewarm связывает A/AAAA с ранним SYN. В штатной конфигурации включён. В одной серии A/B после предварительного DNS новый путь дал 3/3 полных HTTP 404 на корне GGC в первом соединении. [Условия и времена](evidence.md#ev-w2-13) · [Настройка](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/router/config.default#L5) |
| <a id="disc-group-cluster"></a> **DISC-GROUP-CLUSTER** (S7) | В `a98a26a` функция `matching_domain_group` вычисляет основной и совместимый прежний ID. `GroupKey::cluster_fits` принимает нулевой, совпадающий или совместимый прежний ключ. Несовместимые ненулевые кластеры отсеиваются. См. [DISC-CLUSTER-REUSE](#disc-cluster-reuse). [Контракт и тесты](evidence.md#ev-w2-14) · [Выбор ключа](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L462) |

Собственные старые и новые каталоги и A→B сравнивались на стенде и в поле. Были как подтверждённые попадания, так и тайм-аут быстрого кандидата с последующим семейным восстановлением. Одна успешная группа не означает равный результат для остальных имён или провайдеров. [Обработчик раннего SYN](../../crates/r2o-datapath/src/early_tcp.rs) · [Ключ группы](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L369) · [Метрики](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L17371) · [S1–S5](evidence.md#ev-w2-12) · [S6](evidence.md#ev-w2-13) · [S7](evidence.md#ev-w2-14) · [Проверка 0040](evidence.md#ev-w2-16) · [A→B](evidence.md#ev-gt-03)

<a id="disc-group-proof"></a>

### DISC-GROUP-PROOF · Контекст и качество группового наблюдения (E2/E5)

В `GroupKey` есть `network_id` и профиль клиента с обратной совместимостью старых привязок. Текущий `client_profile` описывает TCP timestamps, возможность расширить его до JA4 оставлена на будущее. В наблюдениях учитываются источник, свежесть, стоимость и число проб. Ранжирование отдаёт предпочтение подтверждённому на целевом имени кандидату. E1/E3/E6 отражены в [DISC-GROUP](#disc-group). [Ключ и совместимость](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/catalog.rs#L369) · [Ранг наблюдения](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6607) · [Исторический MVP](evidence.md#ev-w2-46)

В `ee3786c` для установленного группового плана исправлена выборка TCP APPLIED с нулевым trial ID. Проверяются время, порт пробы, сервер, транспорт, профиль и идентификатор плана. Проверка нового назначения и требование протокольного ответа сохранены. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="disc-direct"></a>

### DISC-DIRECT · Видимость прямого доступа для формы потока

Байпас `SET_BYPASS` ставится из наблюдений каталога с привязкой к имени и форме. В поле ECH-форма отличалась от сохранённой TLS 1.3, из-за чего временные планы меняли рабочий прямой трафик. В той серии обработку восстановили наблюдения прямого доступа на новых формах. Наличие механизма и данные конкретного роутера имеют разную область применимости. [Установка байпаса](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L5114) · [Полевой разбор с HTTP и DNS исходами](evidence.md#ev-w1-32)

<a id="disc-panel"></a>

### DISC-PANEL · Диагностика результата Discovery

Панель показывает причины завершения и задержку. Для обычных завершённых карточек введён срок 15 с, для «обходить нечего» — 5 с, что подтверждается изменением `0971544` и проверками жизненного цикла карточек. Результаты прежних полевых наблюдений и времена отдельных ресурсов остаются в протоколах. [Проверки панели](../../crates/r2o-panel/tests/browser.cjs) · [Сроки карточек](https://github.com/t0fox/r2o/commit/0971544) · [Панель 7 декабря](evidence.md#ev-w1-31) · [Живые поиски](evidence.md#ev-w1-33)

В `ee3786c` журнал различает фактическое исполнение, результат протокольной проверки, ошибку процедуры, отказ исполнителя, тайм-аут подключения и причину отказа в допуске. При нехватке слота или заполнении очереди для TCP предусмотрена одна отложенная попытка с прежними ограничениями. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

На базе `662556a` воспроизведена остановка публикации основного отчёта при заполнении минутной истории. В `83fef66` ограничение применяется к обоим рядам. В `b1ff2d8` повторный TCP-сигнал сохраняет паузу после полного отказа HTTP. В `62314d3` добавлены отдельные наблюдения видеосоединений. Панель сверяет ответ каждого сборщика с запросом выгрузки. [Повтор на двух отчётах и границы проверки](evidence.md#ev-diagnostics-1220).

На полевом отчёте `3c87fbc` после заполнения видеожурнала остались только 16 строк. В изменениях от 20 декабря к `af00613` увеличены оба журнала. Объём файлов сохранён, при перегрузке учитываются пропуски в выгружаемой копии. [Повторная публикация и проверка обоих семейств](evidence.md#ev-diagnostics-capacity-1220).

<a id="plat-firewall"></a>

### PLAT-FIREWALL · Проверка правил, очередей и восстановление fw4

F1/F1a и F5 объединяют проверку порядка цепочек, живого peer NFQUEUE и восстановление после пересборки. Приостановка admission в OpenWrt/ImmortalWrt заменила прежний вариант ограниченного допуска новых потоков. Исторические результаты этих двух режимов относятся к разным ревизиям. Остановка возвращает штатный допуск. Конфигурация правил и прохождение LAN измеряются независимо. [nftables](../../crates/r2o-datapath/src/platform/nft.rs) · [iptables](../../crates/r2o-datapath/src/platform/iptables.rs) · [F1/F1a/F5](evidence.md#ev-pl-01) · [Обновление режима fw4](evidence.md#ev-pl-02)

В `dfed3b1` прозрачный Telegram использует общий выбор портов при запуске и восстановлении правил. По умолчанию остаются 443 и 5222. TCP 80 включается явно для obfuscated2 на известных адресах DC в пределах сетей Telegram. Проверены модели iptables и nftables, проверка Telegram Desktop на MIPS BE остаётся открытой. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="plat-account"></a>

### PLAT-ACCOUNT · Conntrack accounting

Проверка разделяет состояние sysctl и выборку счётчиков существующих записей. Прежняя сессия может продолжить обмен без счётчика, пока новая сессия попадает в очередь. Неизвестный procfs учитывается отдельно. [Выборка conntrack](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform.rs#L504) · [F2](evidence.md#ev-pl-01)

<a id="plat-dns-lease"></a>

### PLAT-DNS-LEASE · Восстановление DNS-привязок

Backend проверяет наличие lease и повторно применяет активные записи. Протокол фиксирует восстановление IPv4/IPv6, остаток TTL и fallback для старого ipset. Ограничения UID вынесены в [PLAT-DOH3](#plat-doh3). [Проверка lease](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/nft.rs#L92) · [F6](evidence.md#ev-pl-01) · [Регрессии](evidence.md#ev-pl-05)

<a id="plat-proof"></a>

### PLAT-PROOF · Раздельное доказательство локального и LAN-обмена

Реализованы отдельные признаки исполнения, TLS и клиентского ответа, включая сопоставление события с потоком и планом. В HTTP/3-сценарии 503 остаётся результатом приложения при подтверждённом исполнении. Это свойство диагностических полей совместимо с открытым вопросом политики статусов обычного HTTP в [TLS-HTTP-STATUS](#tls-http-status). [Поля диагностики](../README.md#диагностика) · [F8](evidence.md#ev-pl-01) · [Транзитная проверка](evidence.md#ev-pl-10)

<a id="plat-pmtu"></a>

### PLAT-PMTU · Сброс PMTU при сетевых изменениях

Обработчик маршрутов, линков, адресов и правил входит в платформенный тракт datapath. Платформенный аудит подтверждает сброс устаревшего PMTU по rtnetlink и повторное измерение после события. [Тракт маршрута и raw](../../crates/r2o-datapath/src/raw.rs) · [Обработка события маршрута](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/r2o_route.rs#L1777) · [F10](evidence.md#ev-pl-01)

<a id="plat-memory"></a>

### PLAT-MEMORY · Оценка памяти на ядрах без MemAvailable

На старых ядрах ограничитель замеров оценивает доступную память по свободной памяти и части освобождаемого кэша. Влияние CPU, conntrack и NFQUEUE на допуск замеров оценивается и при неполном сигнале памяти. Отчёт панели о деталях процессов имеет свой возраст. [Разбор meminfo](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/r2o_resource_limit.rs#L239) · [F11](evidence.md#ev-pl-01) · [Давление очередей и свежесть диагностики](evidence.md#ev-nf-02)

<a id="nfq-measure"></a>

### NFQ-MEASURE · Ответы контрольных измерений вне NFQUEUE

nftables сохраняет `MEASURE_MARK` в conntrack и исключает обе стороны контрольного соединения из очереди. iptables использует CONNMARK и connmark. DNS-очередь для принадлежащих своему тракту измерений сохранена. На ARM64 отдельно проверялись метка 47 и обычный пользовательский ответ через R2O. [Тест nftables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/nft.rs#L587) · [Тест iptables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L1520) · [Регрессия DNS-очереди](https://github.com/t0fox/r2o/commit/7d616ca) · [Разбор и замер](evidence.md#ev-nf-03)

<a id="nfq-http-window"></a>

### NFQ-HTTP-WINDOW · Граница позднего HTTP-ответа

Ответное HTTP-окно ограничено восемью дополнительными пакетами, с 9-го по 16-й при стандартном основном окне. Поздние запросы и детекция закрытия остаются видимыми. Замер скорости на ARM64 был внешним и зависел от сети, детерминированная проверка покрывает наличие границы в правилах. [Шаблон nft](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/firewall.nft#L90) · [Тест iptables](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L1552) · [Проверка до и после](evidence.md#ev-nf-05)

<a id="yt-avatar"></a>

### YT-AVATAR · Устаревший план имени блокирует ресурсы YouTube

13 декабря на релизе `r2o-20261213-1220-1a84ad6-49108805861` запросы Chromium/Edge к `yt3.ggpht.com` (аватарки каналов) зависали и завершались `ERR_CONNECTION_RESET` через 39–40 с, тогда как `curl` с Schannel получал тот же URL за 0,12–0,38 с. В каталоге для `yt3.ggpht.com` была сильная привязка `level 3` с планом `1f9913…` (форма ECH, профиль TS, endpoint `203.0.113.60`), полученным ранее для `www.youtube.com`. Chrome шёл на `203.0.113.58`, получал этот план, но ServerHello не приходил. Семейная проверка подтвердила другой план `0d669b…` для формы 13 живым ServerHello, однако `r2o_discovery_existing_binding_blocks_outcome` считал цель уже покрытой старой привязкой и не сохранял результат; старый план продолжал применяться.

Исправление: семейная проверка перед сохранением помечает конкурирующие привязки того же имени, семейства, транспорта, базовой формы и TCP-профиля на перепроверку; та же пометка повторяется на дисковом каталоге перед проверкой покрытия. При подтверждённом семейном плане номинальное покрытие другой формой больше не блокирует сохранение проверенного плана для наблюдаемой формы. Условие — именно подтверждённый семейный план после молчания под прежним планом; обычное одиночное молчание по-прежнему не снимает привязку.

Проверка на роутере: до исправления 5/5 запросов `yt3.ggpht.com` завершились ошибкой через 39–40 с, Edge headless не отдал DOM за 20–30 с. После ручной замены привязки в каталоге браузерный `fetch` — 126 и 91 мс (200 OK, 4159 и 2091 байт), Edge headless — 4 с и 551 байт DOM, главная страница YouTube — 4 аватарки по h2 за 120–128 мс. После развёртывания исправленного контроллера старая привязка получила `recheck_since=2026-12-13T14:57:12Z`, точный `fetch` занял 49 мс, Edge headless — 3,7 с, главная страница — 2 аватарки за 0 и 154 мс. Видеотракт YouTube (4K, первый кадр около 0,5 с, рост буфера с 7,8 до 15,0 с за 4 с) не деградировал. [Замеры](evidence.md#ev-yt-avatar) · [Пометка привязок](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L6331) · [Коммит 587e771](https://github.com/t0fox/r2o/commit/587e771)

Отдельная серия замеров видеотракта устойчивого дефицита не нашла: популярное 4K, редкое 1080p, live 1080p и TCP-only к локальному GGC укладываются в запас по полосе; чистый TCP-only Edge (`--disable-quic`) включал 4K за 251–718 мс и набирал буфер 34,4 с, а разовый TTFB 19 с у редкого ролика не воспроизвёлся. [Видеотракт](evidence.md#ev-yt-video-parity)

**Полевой тест 16 декабря: новые узлы Google Video.** Диагностика `r2o-diagnostics (13).json` (и ранее `(12)`) показала, что новый узел `r5---sn-5go7yner.googlevideo.com` (и узлы `r5---sn-u14g55-c3.googlevideo.com`, `r2---sn-4g5ednks.googlevideo.com`) зависал на первом TLS-соединении: Discovery завершался `inconclusive`/`failed` после 206,7–212,8 с, 73–77 проб с причиной «исчерпан общий бюджет проб Discovery», а в каталоге не было кластерного соседа для переноса плана. Теперь первый SYN для Google-адреса берёт подтверждённый план видеосервера из той же подсети /24 до ClientHello, sibling-поиск учитывает CDN-кластер `sn-...` между зонами `googlevideo.com` и `c.youtube.com` и принимает один успешный обмен такого соседа, а повтор ClientHello под неподходящим планом сначала запускает семейную проверку вместо полной классификации. В полевом прогоне на OpenWrt после развёртывания новый валидный узел `rr3---sn-5go7yner.googlevideo.com` получил `video_neighbor=true`, план `70aeae532e2aad5e45ed96dc6e4613e5`, ServerHello и ответ HTTP 404 за 140 мс (TCP 46 мс, TLS 107 мс); `rr2---sn-5go7yner.c.youtube.com` — за 156 мс. Три чистых контекста YouTube 4K (`hd2160`) дали первый кадр за 252–255 мс после запуска воспроизведения, буфер 4,3–4,9 с сразу и 12,8–13,2 с через 2,1 с, без `stalled` и без повторных остановок. Синтетические имена `rr5---sn-5go7yner.*` не подтвердились как отвечающие TLS-сервером и в зачёт не приняты. [CLS-41](evidence.md#ev-yt-video-neighbor-41)

**Полевой тест 16 декабря: видеосервер Google в российской подсети.** При открытии видео YouTube браузер обращался к `rr5---sn-ug5onuxaxjvh-n8v6.googlevideo.com` (`188.43.61.144`, подсеть `188.43.0.0/16` из `ru-cidr`), но соединение зависало на TLS, хотя каталог и Discovery были активны. Строгий режим «не трогать российские сети» исключал такие адреса из SYN-проб и Discovery, а семейная проба, уже успевшая подтвердить план `70aeae…` за 56 мс, не могла сохранить привязку из-за проверки исключения. Теперь узлы CDN-кластеров `rN---sn-...`/`rrN---sn-...` не считаются российскими целями по одному IP: к ним применяются подтверждённые планы, разрешены пробы и сохранение привязки, а явные пользовательские исключения по IP/подсети/имени сохранены. После развёртывания новый неиндексированный узел `rr1---sn-ug5onuxaxjvh-n8v6.googlevideo.com` (`188.43.61.140`) на первом же SYN получил `video_neighbor=true` и план `70aeae…`, ServerHello и HTTP 404 за 67 мс (TCP 18 мс, TLS 56 мс); ранее зависавший `rr5---sn-ug5onuxaxjvh-n8v6.googlevideo.com` — за 69 мс. [CLS-42](evidence.md#ev-yt-video-ru-cdn-42)

**Уточнение CLS-42 от 18 декабря.** В `a355305` и `7a67fba` контроллер допускал видеоузел, но TCP-зонд повторно проверял только IP. Контрольное рукопожатие также теряло контекст имени. В `a953fd2` проверка учитывает исходное имя и явные исключения. Отдельно ограничена длительность предварительного перебора и всего активного поиска для обычного TLS на видеоузлах. [Условия и результаты](evidence.md#ev-video-discovery-1218).

**CLS-42, повторный подбор 20 декабря.** В отчёте с `3c87fbc` три поиска исчерпали 60 секунд до появления рабочего кандидата в более поздних задачах. В изменениях к `af00613` увеличены сроки обычного TLS на видеоузлах. Повторные проверки учитывают свежесть подтверждения соседнего сервера и исход прямой серии на том же пути. На ПК сокращено число прямых проб при точном повторе. Время до первого кадра на роутере ещё не измерялось. [Каталоги, стенд и границы результата](evidence.md#ev-video-speed-1220).

Отдельный отчёт по MIPS BE на `1a84ad6` касается рывков видео. В `587e771` заменяется привязка после успешной проверки. Работа с доказательством исполнения и допуском в `ee3786c` проверена на ПК. Связанный с рывком эпизод на роутере пока не воспроизведён. [Проверки MIPS BE](evidence.md#ev-keenetic-mips-be-1213).

<a id="tls-http-recheck"></a>

### TLS-HTTP-RECHECK · Зависание HTTP после успешного TLS

**Находка 24 декабря.** `r2o_discovery_settle_direct_http` для ответа с `status=0` после успешного TLS оставлял `direct_http=None` и `direct_clear=false`, назначал 15-секундный неполный повтор и далее действовал обычный cooldown/backoff. Если TLS проходил, а HTTP-ответ не приходил (тайм-аут, EOF или 0 байт), подтверждённое отсутствие HTTP-ответа не запоминалось. Существующий `PlanNews` перепроверял новые планы только для целей с `group_block_proven` (объёмный обрыв) и требовал подтверждённой блокировки базовым вопросом; для «TLS прошёл, HTTP молчит» при появлении нового плана отдельного триггера не было. При этом `r2o_discovery_settle_direct_http` уже различал частичный ответ, 403/404/429/5xx и challenge, а `r2o_named_https_verified` требовал полного прикладного HTTP-ответа.

**Реализовано 24 декабря.** В `fetch.rs` добавлена классификация `r2o_http_post_tls_outcome`: подтверждённое отсутствие ответа (`NoResponse`: TLS/имя подтверждены, статуса и заголовков нет, нет локального предела), медленный/ограниченный (`SlowOrLimited`), частичный (`Partial`), штатный полный HTTP-отказ (`HttpError`) и полный прикладной ответ (`Complete`). `r2o_discovery_settle_direct_http` помечает `NoResponse` отдельным `DirectHttp`-видом и сохраняет только безопасный путь проверенного ресурса (без query/полного URL) в существующих метаданных классификатора. `DiscoveryWorker` запоминает такой ресурс в ограниченном `VecDeque` (16 записей, до 64 ключей проверенных планов, TTL 60 минут, сжатие ёмкости через существующий `maintain_vec_deque`). При новом подтверждении каталога (`confirms`) `r2o_schedule_plan_news` выбирает только новые совместимые планы и ставит существующую семейную задачу в новом режиме `HttpRecheck` с тем же бюджетом 15 с, очередью и слотом замера; новых потоков и таблиц нет. Успех засчитывается только по `r2o_verified_http_response`/`r2o_named_https_verified` (полный HTTP-ответ и точный APPLIED): TLS-only, частичный ответ, EOF, 403/404/429 и тайм-аут не подтверждают восстановление. Любой полученный HTTP-статус или успешный прямой ответ снимает запись; без нового совместимого плана повтор не ставится, дубликаты подавляются активной задачей и списком проверенных планов.

Регрессионные проверки: `fetch::tests::http_post_tls_outcome_separates_absence_slow_partial_errors_and_complete`; `tls_http_absence_records_memory_and_rechecks_only_new_plan`; `http_recheck_requires_full_http_not_tls_only_errors_or_partial`; `http_recheck_does_not_require_base_block_question`; `http_absence_settle_distinguishes_slow_partial_and_http_errors`; `http_absence_memory_is_bounded_expires_and_rejects_sensitive_paths`. Покрыты TLS без HTTP (тайм-аут и EOF), появление нового плана и восстановление, отсутствие повтора без нового плана и при активной задаче, медленный полный ответ, `SlowOrLimited`, частичный ответ, 403/404/429/451, TLS-only без ложного подтверждения, ограничение памяти/срока и отказ сохранять query/опасные пути.

При проектировании учтены статьи Zapret Wiki: [Zapret2/verify-strategy](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md) — проверять реальный прикладной ответ, новое соединение и отдельные домены/CDN, а не только TLS-рукопожатие; [Zapret2/profile-independence](https://vzvbllsxjz.zapret.moe/Zapret2/profile-independence.md) — сайт использует несколько доменов/CDN, и каждый поток получает свой профиль; [Zapret2/desync/multisplit](https://vzvbllsxjz.zapret.moe/Zapret2/desync/multisplit.md) — план действует на установке соединения, поэтому повтор проверяется новым потоком; [DPI/dpi-analysis-pipeline](https://vzvbllsxjz.zapret.moe/DPI/dpi-analysis-pipeline.md) — послойная проверка TLS и приложения; [DPI/nextdns-doh-sni-block-october-2026](https://vzvbllsxjz.zapret.moe/DPI/nextdns-doh-sni-block-october-2026.md) — успешный TLS/имя не гарантирует прикладной ответ и объём. [Аудит и проверки](evidence.md#ev-tls-http-recheck-1224)

<a id="disc-volume-network"></a>

### DISC-VOLUME-NETWORK · Сетевая память небольших объёмных обрывов

**Реализовано и переработано 28 декабря.** Подтверждённые каталогом записи обрывов примерно на 16 КБ (сигналы `volume`, `rx-volume`, `rx-volume-wire` в пределах 64 КБ) переносятся в ограниченную сетевую историю `state/volume-network.json` (до 64 источников). Подбор для нового адреса без точной привязки встроен в общую область Discovery и Learning: кандидат и цель описываются `GroupKey` с `network_id`/`cluster_id` из `network_scope` и `cluster_id_for_endpoint`, учитываются домен, CDN-кластер, подсеть `/24` (IPv4) или `/48` (IPv6), необязательный ASN, профиль клиента, тип обрыва, успешность и давность опыта. План допустим только при совпадении подсети или ASN и совместимой базовой области; устаревшие записи (старше 6 часов) и записи с тремя неудачными проверками не используются. Для каждого нового адреса `same_target=false`, поэтому план считается только кандидатом и требует собственной HTTPS-проверки; доверие без пробы остаётся лишь для уже подтверждённых имени, адреса и формы. Проверка и поиск дополнительно требуют прохождения прежней границы обрыва по телу HTTP или объёму TLS-wire.

В datapath команда `SET_VOLUME_NETWORK` теперь передаёт ограниченный список подтверждённых префиксов `/24` и `/48` (не более 64; пустой список очищает режим). Глобального удержания SYN на 443 для произвольных адресов больше нет; базовая SYN-проба сохранена. Удерживается только первый SYN для адреса из известного префикса или при обычном кандидате каталога/sibling; контроллер применяет найденный сетевой план через временную endpoint-пробу до ClientHello, не создавая постоянную привязку к имени и не разрешая новое имя в IP. Если подходящего плана нет, SYN сразу освобождается. Действуют прежние исключения частных, российских и пользовательских адресов и имён, а также правило `R2O_IPV4_PREFERENCE`.

Фоновая проверка выполняется существующим семейным обработчиком в отдельном режиме: для каждой записи истории раз в половину срока (или с нарастающей паузой после ошибки) выполняется HTTPS-запрос с сохранённым планом на исходный публичный endpoint и проверяются `APPLIED` и полный прикладной ответ. Успех продлевает подтверждение, три последовательные неудачи оставляют надгробие, чтобы тот же план из каталога не возвращался в подбор.

**Дополнено 28 декабря.** Неплановые зависания и сбросы HTTPS-потока после ServerHello в диапазоне примерно 16 КБ сами пополняют сетевую память: оценка события сохраняется как наблюдение с типом обрыва, а подтверждённый объёмным RX-замером обрыв задаёт точную границу `cut_kb`. Для подтверждённых наблюдений контроллер в фоне использует существующий групповой/родственный подбор Discovery, затем сгенерированные безымянные TLS-планы (приманка ClientHello, MD5-фальшивка и разрезы `payload_start`) тем же семейным обработчиком с проверкой `APPLIED`, полного прикладного ответа и прежней границы обрыва. Сгенерированные варианты кешируются по семейству, форме и окну отправки. Успешный план становится проверенной записью сети или ASN (в том числе при применении плана из общей группы), а неудачные попытки соблюдают паузу от 30 с (до пяти попыток), после чего наблюдение ждёт нового подтверждённого обрыва или истечения шестичасового срока. ECH-формы и их TCP-контексты поддерживаются в подборе, ранней подготовке TCP, фоновой проверке и поиске через ECH GREASE. Для IPv6 история хранится отдельно в `state/volume-network6.json`.

Индекс каталога строится один раз при изменении поколения каталога и переиспользуется при раннем выборе и слиянии истории; строки планов разделяются через `Arc`, лишние обходы каталога и копирования на каждый SYN исключены. История сохраняется атомарной заменой с восстановлением временного `.pending`-файла, объединением частых изменений и записью только при фактическом изменении. В панели диагностики добавлена карточка локального статуса ASN без кнопок загрузки.

Автоматическая загрузка базы ASN полностью убрана; зависимость `ureq`, адрес `R2O_ASN_DB_URL` и фоновые HTTP-запросы удалены. Необязательный компактный бинарный индекс `state/ip2asn.bin` или явный `R2O_ASN_DB` готовится вне роутера командой `r2o-controller --build-asn-index INPUT OUTPUT` по формату с magic `R2OASN1`, контрольной суммой FNV-1a и пределами 2 млн IPv4 / 1 млн IPv6 диапазонов и 48 МиБ. Потоковый импорт TSV/gzip-TSV переиспользует буфер CSV; старый локальный `state/ip2asn-combined.tsv` при наличии однократно сворачивается в бинарный индекс и удаляется. Без индекса работают только подсети `/24` и `/48`, ASN остаётся необязательным признаком подбора.

Проверки: модульные тесты `volume_network::tests::*` (соседняя сеть, ASN между разными префиксами, большие/устаревшие/точные записи, продление и истечение истории, надгробия после трёх неудач, наблюдения и их паузы/надгробия, генерация и проверка планов всех форм включая ECH, кеш индекса каталога и ограничение 64 записей, активные префиксы `/24` и `/48`, `same_target` для нового адреса, бинарный формат и импорт ASN), интеграционные тесты `early_tcp_preflight_tests::network_small_volume_cut_plan_is_offered_to_neighbour_endpoint`, `verified_network_history_is_trusted_for_arbitrary_endpoint_and_checks_in_background`, `client_volume_observation_builds_ech_background_search_without_catalog`, `volume_network_search_rotates_candidates_and_checks_ech_record`, `volume_network_search_rejects_unsuitable_observations`, `volume_network_probe_and_ech_snapshot_rules`, `volume_network_event_size_bounds` и `volume_network_boundary_requires_bytes_past_cut`, тесты протокола `early_tcp_event_tests::volume_network_prefixes_roundtrip_and_validation` и datapath `volume_network_switch_enables_only_listed_https_prefixes_and_resets`. При проектировании учтены принципы статей Zapret Wiki [«Проверка стратегий»](https://vzvbllsxjz.zapret.moe/Zapret2/verify-strategy.md), [«multisplit»](https://vzvbllsxjz.zapret.moe/Zapret2/desync/multisplit.md) и [«ТСПУ и TCP-окно»](https://vzvbllsxjz.zapret.moe/DPI/tspu-tls-ip-filter-tcp-window-october-2026.md): решение применяется на установке соединения, проверяется прикладным ответом, а состояние ограничено по объёму и времени. [Проверки и границы](evidence.md#ev-volume-network-1228) · [Наблюдения, поиск и ASN](evidence.md#ev-volume-network-search-1228) · [Переработка сетевой памяти](evidence.md#ev-volume-network-arch-1228)

<a id="disc-foundations-1228"></a>

### DISC-FOUNDATIONS · Ограниченные быстрые проверки, точные ключи задач и статистика

**Реализовано 28 декабря.** `fast_attempted` в семейном обработчике заменён ограниченным LRU на 128 целей с TTL 10 минут: исчерпание лимита больше не отключает быстрые проверки для новых целей навсегда, а повтор после TTL снова допустим; неудачная постановка в очередь запись освобождает. Ключ задачи Discovery теперь включает host, endpoint, транспорт, семейство, форму и TCP-профиль, а ключ подтверждённого отказа/паузы — ещё и форму с профилем, поэтому несовместимые цели не делят активную задачу и cooldown. DNS-привязка в раннем TCP при нескольких разных именах одного клиента+адреса возвращает неоднозначность (как и MAC-ветка), учитывает TTL и не продлевает срок ответа; MAC-связка между семействами сохранена. `time_to_first_plan_ms` обновляется на каждом подтверждённом первом плане пользовательской цели (Discovery/Fast и SYN-проба), хранит число наблюдений и оценки p50/p95 по корзинам; `probes_saved_family` считает полный список кандидатов до усечения быстрой проверки, а лог группового переноса обновляется по всем счётчикам, включая `probes_saved_family`, `false_binding_demoted` и samples. [Проверки](evidence.md#ev-discovery-stage1-1228)

<a id="disc-scheduler-1228"></a>

### DISC-SCHEDULER · Приоритетная очередь семейных проверок

**Реализовано 28 декабря.** `R2oFamilyRecoveryWorker` больше не выполняет единую FIFO-очередь: задачи делятся на `ActiveClient`, `Fast`, `FullDiscovery` и `Background`. Активные и быстрые проверки выбираются раньше полного Discovery и фоновых задач; одновременно выполняется не более одной фоновой проверки, поэтому фон не занимает оба worker-слота. При заполнении очереди высокоприоритетная задача вытесняет фоновую, повторная цель не создаёт вторую задачу и ужесточает общий дедлайн (с повышением режима при более срочном запросе), просроченные задачи снимаются первыми, а старение ожидающих задач ограниченно поднимает приоритет для защиты от голодания. `R2oMeasurementGate` получил приоритет для семейных waiters: при освобождении слота первым выбирается быстрый/активный запрос, а не фоновая проверка; адаптивный предел CPU/RAM/NFQUEUE и существующие очереди переиспользованы. [Проверки](evidence.md#ev-discovery-stage2-1228)

<a id="disc-early-prefetch-1228"></a>

### DISC-EARLY-PREFETCH · Индекс и кеш раннего TCP-preflight

**Реализовано 28 декабря.** Выбор sibling-кандидата для первого SYN вынесен в компактный `R2oEarlyTcpCatalogIndex`, который строится при изменении каталога и индексирует привязки по регистрируемому домену и наблюдения по имени: горячий путь не обходит коробки, планы и все наблюдения каталога. Подготовленные `PreparedCandidate` (проверка формы, `validate_runtime_plan` и `scoped`) кешируются ограниченным LRU на 128 записей по хешу текста плана и форме; повторный SYN не компилирует план заново. `R2oEarlyTcpState` хранит ограниченный LRU результатов HTTPS-пробы раннего плана: подтверждённый тот же host/endpoint/форма/профиль не пробуется повторно 10 минут, недавняя неудача получает паузу 30 секунд; это не отменяет обязательную собственную проверку нового адреса. В datapath таблица DNS-имён при переполнении вытесняет запись с наименьшим остатком TTL. Базовая SYN-проба и раннее освобождение SYN без кандидата сохранены. [Проверки](evidence.md#ev-discovery-stage3-1228)

<a id="disc-outcome-ranking-1228"></a>

### DISC-OUTCOME-RANK · Ожидаемое время и подтверждённые неудачи в Outcomes

**Реализовано 28 декабря.** Ранжирование подтверждённых планов переведено с приблизительной стоимости на ожидаемое время до успешного прикладного обмена: учитываются сглаженная вероятность успеха `(s+1)/(s+f+2)`, средняя длительность и число проб успешной попытки, средняя длительность подтверждённой неудачи, число и давность неудач, давность успеха и неопределённость по объёму статистики. План с вероятностью ниже 0,6 или ожидаемым временем выше предела сохраняет только слабый сигнал давности и не вытесняет базу каталога. В строке истории появились `failures`, `failure_at` и `average_failure_ms` (с обратной совместимостью снимка); они обновляются только подтверждённым отказом `Rejected`, а `LocalError`, `Cancelled`, `Unknown`, `TransportRejected`, `Handshake`, `TransportAck` и `ProtocolResponse` не штрафуют план. Опыт действует строго в пределах `ProbeScope`: тот же маршрут (`path`), порт, семейство, форма и TCP-профиль; успех или отказ на другом маршруте не меняет текущий ранг. Записанные данные обновляются при каждом терминальном событии, лишних фоновых вычислений и ML нет. [Проверки](evidence.md#ev-discovery-stage4-1228)

<a id="disc-negative-experience-1228"></a>

### DISC-NEGATIVE-EXPERIENCE · Адаптивные паузы подтверждённого отказа

**Реализовано 28 декабря.** Подтверждённый отказ (`Rejected`) в Outcomes хранит точную область `ProbeScope` (маршрут, порт, семейство, форма, TCP-профиль) и цель (`host+endpoint`), число последовательных отказов `rejected_streak` и общую статистику неудач. Пауза начинается с 10 минут и удваивается при каждом повторном подтверждённом отказе той же цели до 7 суток (`MAX_AGE`); после истечения паузы лестница начинается заново, свежий прикладной успех той же цели снимает отказ, а смена WAN/маршрута (`path`), endpoint или профиля даёт другую область, на которую старый отказ не переносится. `rejected_here` и `HistorySnapshot.rejection_fresh` используют адаптивный срок; локальные ошибки, перегрузка, отмена и неопределённые исходы (`LocalError`, `Cancelled`, `Unknown`, `TransportRejected`, `Handshake`, `TransportAck`, `ProtocolResponse`) не увеличивают ни счётчик отказов, ни паузу. [Проверки](evidence.md#ev-discovery-stage5-1228)

<a id="disc-classification-1228"></a>

### DISC-CLASSIFICATION · Классы исходов, граница обрыва и обратная связь клиента

**Реализовано 28 декабря.** Терминальный исход пробы разделяет APPLIED, TCP ACK, ServerHello/рукопожатие, протокольный ответ и прикладной успех: полный HTTP 4xx/5xx и корректный DNS-ответ дают `ProtocolResponse` (не `Application` и не `Handshake`), подтверждение только TCP без TLS — `TransportAck`. Добавлен компактный классификатор `FailureClass` и счётчики `Diagnostics.failures` для DNS, TCP, TLS, QUIC, объёмного обрыва, серверного отказа (включая challenge/блок-страницы), сетевой нестабильности, локальных ограничений и неопределённых исходов; классификация только диагностическая и не записывает отказ в историю ранжирования, поэтому 429/500/503, challenge, локальные лимиты, потери событий и отмена план не штрафуют. Проверка `r2o_volume_network_boundary_passed` теперь требует строго больше байтов, чем подтверждённый порог `cut_kb`, — ответ, оборвавшийся ровно на прежней границе, не считается её прохождением; ranged-проверка уже была строгой. Обратная связь реального клиента (`client_strike` по явному TLS alert) по-прежнему ограничена точной областью и целью: чужой профиль, имя или endpoint не снимает и не переносит доверие. [Проверки](evidence.md#ev-discovery-stage6-1228)

<a id="disc-key-integration-1228"></a>

### DISC-KEY-INTEGRATION · Согласование ключей Discovery с существующими путями

**Реализовано 28 декабря.** После включения endpoint, формы и TCP-профиля в ключи задач и отказов согласованы горячие пути. Снимок ClientHello отклоняется, если для того же host/transport/family/profile уже активна задача с другим endpoint или несовместимой формой; новые совместимые кандидаты ожидающей семейной проверки добавляются в существующую задачу без дубля; уточнение адреса из `0.0.0.0`/`::` переносит запись поиска под фактический endpoint с сохранением отчёта и сбросом устаревшего видео-курсора; завершение ECH-задачи после регрессии в GREASE снимает исходную активную задачу. Строка истории Outcomes с новыми полями статистики умещается в прежние 120 байт (64 записи меньше 8 КиБ). Тесты обновлены под новую область ключей, устаревший тест слияния несовместимых endpoint удалён; матрица этапа 7 не добавлялась по решению пользователя. [Проверки](evidence.md#ev-discovery-final-1228)

<a id="disc-cache-isolation"></a>

### DISC-CACHE-ISOLATION · Изоляция кеша ранних проверок

**Реализовано 28 декабря, уточнено 29 декабря.** В ключ `R2oEarlyTcpProbeKey` добавлены идентификатор плана, отпечаток маршрута, поколение сети, ресурс проверки, домен/фактическая граница/диапазон обрыва и длина приветствия, поэтому подтверждение или пауза ранней HTTPS-пробы не переносятся на изменённый план, другой WAN/маршрут, поколение сети, endpoint, форму, TCP-профиль, ресурс или Range. Датапат подписывает `R2oEarlyTcpEvent` поколением таблицы маршрутов и отдельным событием `EVENT_R2O_ROUTE_GENERATION` сообщает смену поколения; старый короткий формат события и старые состояния без новых полей читаются как раньше. Перед применением асинхронного результата ранней пробы и семейной задачи повторно сверяются маршрут, поколение сети, профиль и контекст ресурса; устаревший результат отбрасывается и не пишется в кеш. Наблюдения каталога и записи сетевой истории ограничены совместимой сетью, TCP-профилем и ресурсом (нулевые значения старых записей остаются wildcard). **Уточнено 29 декабря:** смена поколения сети синхронно сбрасывает и кеш маршрутов, и кеш сетевого отпечатка; кеш сети ограничен 32 записями с вытеснением самой старой, а вычисление отпечатка (маршрут, MTU, DNS) перенесено из основного цикла в ленивый ограниченный исполнитель. Неизвестная текущая сеть получила отдельный маркер `R2O_NETWORK_ID_UNKNOWN` и больше не считается wildcard: новые наблюдения не получают чужое доверие, старые записи с нулевым `network_id` остаются совместимыми; индекс сетевой истории перестраивается только после определения сети. [Проверки](evidence.md#ev-disc-cache-isolation-1228) · [Уточнение 29 декабря](evidence.md#ev-disc-cache-isolation-1229) · [Повторное ревью](evidence.md#ev-disc-review-1229)

<a id="disc-strict-volume"></a>

### DISC-STRICT-VOLUME · Строгая проверка прохождения объёмного обрыва

**Реализовано 28 декабря, уточнено 29 декабря.** Введена единая `R2oVolumeBoundary`: она разделяет HTTP Body и TLS Wire, использует фактическую границу частичного ответа в байтах (округление по КБ осталось только запасным вариантом), требуемый диапазон и ресурс, а также полноту подтверждённого прикладного ответа. Ранняя проба, обе ветви семейного перебора, перебор объёмного восстановления и фоновая перепроверка передают фактический Range через `IdentityRange` и соответствующий encoding; `passed_for_request` сверяет путь, диапазон и encoding запроса с границей. HTTP Body проверяется только по телу в identity-кодировке (статус 200/206, байты строго больше границы, диапазон покрыт, 206 соответствует запрошенному диапазону), TLS Wire — только по байтам TLS-записи, без подмены одним доменом другого. Неизвестный старым записям домен требует выполнения обоих условий. В фоновом семейном переборе кандидатов граница проверяется внутри цикла: недостаточный ответ не завершает подбор, а передаёт проверку следующему кандидату в том же ограниченном бюджете. Сетевая история и план дополнительно хранят домен, фактическую границу и диапазон (с `serde(default)`), причём нулевые/неизвестные поля не сериализуются; кандидаты поиска используют ресурс исходного обрыва. **Уточнено 29 декабря:** положительный опыт и `Application`-привязка фиксируются только после окончательной строгой проверки (`body_framing_valid`, отсутствие `resource_mismatch`, полный прикладной ответ и точный APPLIED); неподтверждённый `Application` сохраняется только в диагностике и не попадает в историю и сравнения. [Проверки](evidence.md#ev-disc-strict-volume-1228) · [Уточнение 29 декабря](evidence.md#ev-disc-strict-volume-1229) · [Повторное ревью](evidence.md#ev-disc-review-1229)

<a id="disc-unified-deadlines"></a>

### DISC-UNIFIED-DEADLINES · Единые дедлайны, неблокирующий цикл и типизированные исходы

**Реализовано 28 декабря, уточнено 29 декабря.** Ранняя HTTPS-проба вынесена из основного цикла контроллера в ограниченный on-demand исполнитель (`R2oEarlyTcpProbeWorker`, очередь одновременных проб 8 — `R2O_EARLY_TCP_PROBE_QUEUE`; отдельный лимит ожидающих подтверждений — 64 — `R2O_EARLY_TCP_PENDING_LIMIT`, в прежнем отчёте эти лимиты смешивались; каналы и поток создаются при первой задаче, простой завершает поток, постоянных потоков нет): основной цикл только ставит задачу с уже открытым сокетом и забирает готовый результат по уведомлению или короткому таймауту, пока проба в работе. Установка временной пробы, TCP-соединение, TLS-рукопожатие, HTTP-обмен, удаление пробы, установка клиентского плана и освобождение SYN используют один абсолютный дедлайн; при занятой очереди или истечении срока SYN освобождается fail-open, временная проба снимается, а локальный/неопределённый исход не пишется в кеш. Выбор маршрута вынесен в ограниченный кеш `route_scope` (256 записей, TTL 30 с, сброс по поколению сети); основной цикл читает его без блокирующего rtnetlink, промах обновляет ленивый on-demand поток, фоновые потоки прогревают запись сами. Классификация отказов переведена с анализа строк на `ProbeFailureKind`: `TrialEvidence`, `R2oCandidateTrialEvidence`, `FailureContext` и `R2oFamilyRecoveryOutcome` передают типизированную причину (DNS, соединение, тайм-аут, TLS, HTTP, протокольный отказ, локальный лимит, бюджет, отмена и др.), а `classify_failure` больше не ищет подстроки в сообщениях об ошибках. Истечение семейной задачи в очереди до выполнения первой пробы помечается `queue_expired` и не запускает полный классификатор; исходы очереди, локальных ограничений, отмены и бюджета не изменяют сетевую историю. Минимальная достаточность лимитов обоснована локальным детерминированным синтетическим бенчмарком `scripts/queue_limit_bench.rs`, читающим фактические константы: ранняя очередь 8 поглощает залп 8 одновременных проб без overflow (1–4 дают 14 000–8 000 отказов на 2000 повторов), 64 ожидающих подтверждения не теряют записи при 6 событиях/с и TTL 10 с (пик 61; лимит 32 даёт 691 вытеснение), семейная очередь 8 при 2 воркерах не отбрасывает задачи в смешанной нагрузке (4 — 80 отказов активных и 70 фоновых; 16 не улучшает p50/p95), 24 кандидата покрывают три пакета по 8 без потерь, 256 записей `route_scope` удерживают 93,33% попаданий для 200 ключей (128 — 62,65%, 512 не улучшает), 24 контекста возобновления не вытесняются для 20 целей, 32 tried покрывают 4 пакета по 8, а старение ограничивает голодание фона (в обновлённом планировщике — 10 с от реального 15-секундного бюджета). Это синтетические/model-замеры без новых зависимостей; полевые CPU/RSS/PSS, число проб, ложные подтверждения, p50/p95 и холодная матрица на роутере недоступны в текущем окружении и не заявляются. **Уточнено 29 декабря:** служебные и очищающие кадры после дедлайна (освобождение SYN, удаление временных проб, отзыв привязок, shutdown) отправляются неблокирующе через ограниченную очередь с сохранением границ кадров; установка и удаление ранних TCP-проб переведены на асинхронный ACK/дедлайн, а длина синтетического ClientHello вычисляется без повторной сборки буфера. [Проверки](evidence.md#ev-disc-unified-deadlines-1228) · [Уточнение 29 декабря](evidence.md#ev-disc-deadlines-1229) · [Лимиты и замеры](evidence.md#ev-disc-queue-limits-1229) · [Повторное ревью](evidence.md#ev-disc-review-1229)

<a id="disc-resumable-discovery"></a>

### DISC-RESUMABLE-DISCOVERY · Возобновляемый контекст Discovery

**Реализовано 28 декабря, исправлено 29 декабря.** В `R2oDiscoverySearches` добавлен ограниченный кеш `resume` (не более 24 целей): для каждой цели хранится контекст измерения (цель, отпечаток маршрута, идентичность содержимого снимка каталога, окно отправки и хеш ClientHello без копирования приветствия), до 32 проверенных ключей, курсор последнего фактически проверенного кандидата, позиция, остаток бюджета 67 проб и TTL 4 минуты. Курсор `OwnFirstBatches` применяется к полному списку до фильтрации tried/seen; бюджет уменьшается на пробы базовой проверки, классификатора, вопросов о свойствах и каждого кандидата всех фаз, а исчерпанный остаток сразу возвращает ограниченный исход без нового перебора. Чтение контекста не продлевает TTL, запоздалый `resume_note` не воскресает просроченную запись, а смена маршрута, содержимого каталога, окна отправки, ClientHello или TTL сбрасывает контекст; подтверждённый план или прямой ответ очищают запись. Новых файлов состояния, зависимостей и фоновых потоков нет. **Исправлено 29 декабря:** `resume_begin` стартует с фактического остаточного бюджета (67 проб, плюс 266 для сетевого ECH/RX-поиска), `classifier_limit` и `r2o_discovery_remaining_probes` всегда считают остаток от общего лимита; убраны сбросы бюджета в ECH RX/fallback. Курсор объёмного поиска и `tried_plans`/`own_seen`/`own_tried` продвигаются только по фактически проверенным кандидатам, недопроверенная партия пересобирается, а `begin_observation_search` больше не сдвигает курсор до пробы. [Проверки](evidence.md#ev-disc-resumable-discovery-1228) · [Исправление 29 декабря](evidence.md#ev-disc-resume-1229) · [Повторное ревью](evidence.md#ev-disc-review-1229)

<a id="disc-cancellable-background"></a>

### DISC-CANCELLABLE-BACKGROUND · Отменяемый фон и отбрасывание устаревших результатов

**Реализовано 28 декабря, исправлено 29 декабря.** Каждая задача `R2oFamilyRecoveryWorker` получила индивидуальный токен отмены и отпечаток маршрута/поколения сети. При отмене завершённый кандидат сохраняет свой результат и исключается из повторной проверки, а в очередь возвращаются только оставшиеся кандидаты; отмена после последнего кандидата не запускает полный классификатор. Срочный запрос к уже выполняемой цели сохраняется как повышение приоритета (`upgrades`) с минимальным дедлайном и слиянием оставшихся кандидатов; после завершения/возврата старой задачи он ставится в очередь, а не отбрасывается. Смена WAN/маршрута/поколения отменяет активные задачи, удаляет устаревшие повышения и отбрасывает устаревший результат; фон не возобновляется на новом маршруте. Старение очереди рассчитывается от реального 15-секундного бюджета и стоимости пробы (5 с): четыре ступени за 10 с поднимают фон выше свежих активных запросов, оставляя время на одну пробу; при равенстве выбирается более ранний дедлайн. Срочная задача мягко останавливает только фон и не отменяет полноценный Discovery других целей; при перегрузке CPU/RAM/NFQUEUE фоновые задачи приостанавливаются с сохранением кандидатов и продлением дедлайна на время паузы. Лимит кандидатов задачи вынесен в отдельную константу 24 и больше не совпадает с лимитом очереди 8. Подтверждённый результат по-прежнему требует точного APPLIED и полного протокольного ответа; нейтральные исходы не штрафуют историю. [Проверки](evidence.md#ev-disc-cancellable-background-1228) · [Исправление 29 декабря](evidence.md#ev-disc-background-1229)

<a id="disc-comparative-learning"></a>

### DISC-COMPARATIVE-LEARNING · Сравнительное обучение Outcomes

**Реализовано 28 декабря, исправлено 29 декабря.** Outcomes сравнивает кандидатов в одинаковых условиях по компактной паре счётчиков побед/поражений (`PeerComparison`), но теперь отдельно хранит время и стоимость реального измерения (`measured_at`, `measured_ms`, `measured_probes`, `measured_result`) и время сравнения (`compared_at`). Сравнение учитывается только при совпадении `ProbeScope` (маршрут, порт, семейство, форма, TCP-профиль), цели и окна 10 минут; побеждает подтверждённый прикладной успех с меньшей фактической стоимостью измерения (время + пробы), успех выше подтверждённого отказа, два отказа не сравниваются. Затухание и поправка к ожидаемому времени (`−35%…+50%`) считаются от `measured_at`, поэтому новые сравнения не продлевают актуальность старых результатов; новое измерение не пересчитывает более старые измерения того же кандидата и не смешивает средние других целей. Ошибки сети, серверные ответы, локальные ограничения, отмена и неопределённые исходы в сравнения не попадают и не штрафуют план; на другой цели парные данные не применяются. Строка `Entry` осталась 120 байт; сравнения хранятся отдельным массивом (32 байта на запись, 2048 байт на 64 строки) и в необязательном метаполе `cmp` снимка в формате `r2c2` (30 байт на строку; старые снимки `r2c1` читаются, их записи без `measured_*` затухают по `compared_at`, но не участвуют в новых сравнениях; при нехватке места сравнения отбрасываются раньше истории). [Проверки](evidence.md#ev-disc-comparative-learning-1228) · [Исправление 29 декабря](evidence.md#ev-disc-comparative-1229)

<a id="disc-adaptive-first-candidate"></a>

### DISC-ADAPTIVE-FIRST-CANDIDATE · Адаптивный первый кандидат вместо безусловного группового приоритета

**Реализовано 28 декабря, исправлено 29 декабря.** Сортировка `r2o_sort_recovery_candidates` учитывает ранг `Outcomes::ranking`, но вытесняет групповой план совместимым локальным кандидатом только при достаточно убедительном подтверждённом опыте: ранг локального кандидата должен быть не ниже `REPEATED_EVIDENCE_RANK` и строго выше эффективного ранга группового плана (не ниже того же порога). Одиночный слабый успех (`expected_success_time_ms` ещё не подтверждает повторяемость) больше не обгоняет групповой план; при равном ранге групповой план идёт первым. Строгая совместимость кандидатов по форме, семейству, TCP-профилю, транспорту и подтверждённой привязке сохранена; порог `REPEATED_EVIDENCE_RANK` сохранён. **Исправлено 29 декабря:** быстрая семейная проверка всегда делает ровно одну пробу, в том числе при дедупликации, объединении и повышении приоритета; остальные кандидаты сохраняются в ограниченном LRU и подмешиваются к следующему полному поиску. Повышение приоритета ожидающей задачи возвращает признак постановки, а cooldown не сбрасывается при дедупликации, объединении, повышении или активной задаче; полноценное подтверждение (точный APPLIED + полный протокольный ответ, проверка границы обрыва при наличии) сохранено. [Проверки](evidence.md#ev-disc-adaptive-first-candidate-1228) · [Исправление 29 декабря](evidence.md#ev-disc-adaptive-first-candidate-1229) · [Повторное ревью](evidence.md#ev-disc-review-1229)

<a id="disc-ipc-performance"></a>

### DISC-IPC-PERFORMANCE · Неблокирующие IPC-очистки и длина ClientHello без сборки

**Реализовано 29 декабря.** `ControlClient` получил ограниченную очередь отложенных служебных кадров (64 кадра / 256 КиБ) с неблокирующей отправкой через `MSG_DONTWAIT`: освобождение удержанного SYN, удаление временных TCP/адресных/STUN-проб, отзыв HTTP-привязок и очистка при остановке больше не вызывают блокирующий `write_all` после исчерпания дедлайна. Частично записанный кадр остаётся первым в очереди, поэтому границы кадров не нарушаются; основной цикл дописывает очередь перед ожиданием событий, а интерактивные команды сначала завершают отложенные кадры. Установка и удаление временных проб раннего TCP-preflight переведены на асинхронную схему с ожиданием ACK или дедлайна в основном цикле; удаление пробы после результата выполняется без ожидания. Длина синтетического ClientHello для современных, legacy и адресных форм вычисляется по кешированному шаблону без сборки буфера, для ECH используется ограниченный LRU-кеш длины (64 записи). [Проверки](evidence.md#ev-disc-review-1229)

<a id="disc-direct-protection"></a>

### DISC-DIRECT-PROTECTION · Защита прямого доступа от ошибочных автоматических планов

**Реализовано 29 декабря.** По диагностике TikTok (`api16-normal-ycru.tiktokv.com`, `lf16-effectcdn-sg.tiktokcdn.com` и др.) полный прямой HTTP 403/404/5xx принимался семейной проверкой за подтверждение обхода и сохранялся как автоматическая привязка, после чего план ломал клиентские потоки; кроме того, серия базовых проб 2/3 (`Flaky`) запускала перебор содержимого. Введён общий слой `r2o-core::direct_guard` и интеграция `r2o-controller::direct_protection` без хардкода сервисов; область защиты задают имя, семейство, транспорт, базовая форма TLS, TCP-профиль, сеть и CDN-кластер. Все семь этапов выполнены в одном изменении:

- **Direct protection.** Полный прямой HTTP-ответ (403/404/4xx/5xx, CAPTCHA, `application-refused`, `protocol-only`) классифицируется как `Reachable` и защищает прямой путь; полезный обмен 2xx/3xx — как `Working`. Подтверждённый прямой проход приоритетнее автоматических SYN, раннего TCP-preflight, семейных, групповых, sibling, объёмных и QUIC-планов. В datapath `SET_BYPASS` перекрывает точные именные, суффиксные, пробные и адресные автоматические планы с учётом базовой формы, контекстов 8–13 и пары ECH↔TLS 1.3, сохраняя ручной/статический fallback. Для прямого прохода в каталог пишется ограниченная `DIRECT_CLEAR`, в runtime ставится `SET_BYPASS` (включая уже существующие команды каталога/`.ru` с `area_id`).
- **Классификация.** Одиночные тайм-ауты, локальные ошибки, DNS-сбои, неполные ответы и временные сетевые ошибки не считаются блокировкой или прямым успехом и не запускают сохранение/откат. Серия `Flaky` с большинством успешных базовых проб (2 из 3) помечается как прямой путь: `direct_clear=true`, перебор содержимого и сохранение плана запрещены.
- **Временные кандидаты.** APPLIED и ServerHello больше не сохраняют постоянную привязку и не дают голос группе. Для именованных и адресных целей, включая SYN-кандидат и семейный подбор, требуется полный прикладной обмен (2xx/3xx без CAPTCHA/блокировки; TLS-only, replay, 4xx/5xx и CAPTCHA недостаточны) и доказанная нужда в плане. Временный SYN-кандидат хранится в ограниченном списке (до 32 записей): ServerHello запускает сравнение прямого пути, а при подтверждённой блокировке — фоновую проверку полного HTTPS-ответа под планом через `HttpRecheck`; только после её успеха создаётся привязка и запись группы.
- **Сравнение.** Прямой замер и план проверяются в одинаковых условиях (тот же host/endpoint/форма/путь); при равном успехе или полном прямом ответе выбирается прямое соединение. При противоречивых/неопределённых исходах временный кандидат сравнивается напрямую и не сохраняется без подтверждённой нужды.
- **Изоляция.** `r2o_save_syn_probe_binding` заменена на `r2o_promote_syn_probe_binding`: цель берётся из точного потока через `target_for_tcp_flow`, а не из последнего ClientHello на endpoint. Область `DIRECT_CLEAR`, `GuardScope`, запретов планов, сравнений и перепроверок разделяет CDN-кластер, TCP-профиль, транспорт/протокол, семейство и сеть; ECH и обычный TLS 1.3 одной базовой формы совместимы, широкие переносы исключены.
- **Автооткат.** При прямом проходе или `FLOW_UNFIT` автоматическая привязка снимается из runtime (`DEL_NAME`/`DEL_ADDR`/`DEL_ENDPOINT`) и помечается/удаляется в каталоге; если сохранено предыдущее рабочее состояние с другим планом, оно восстанавливается, иначе ставится `SET_BYPASS` и плохой план запрещается в `DirectGuard` до нового прикладного доказательства. Ручные и статические правила не затрагиваются.
- **Старый каталог.** `DIRECT_CLEAR`/сомнительные привязки старого формата без новых полей читаются как совместимые (wildcard `tcp_profile`/`cluster_id`/`network_id`), не переписывают формат и перепроверяются один раз на состояние при обращении к ресурсу (`ClientHello` → ограниченный `begin_comparison`/`recheck_due`). Прямой ответ снимает старую запись, не трогая другой CDN/профиль.

Ограничения: проверка выполнена модульными и бинарными тестами под Linux-ядром в QEMU (x86_64-musl), полевой приёмки на реальном роутере Keenetic/OpenWrt с браузерной матрицей 2/3 и реальными TikTok-потоками в этом окружении не было; CPU/RSS/PSS на роутере не измерялись (на Windows PSS недоступен). Локальная MIPSEL-сборка недоступна (нет prebuilt `mipsel-unknown-linux-musl`), MIPSEL и полный CI остаются проверкой в CI. [Изученные материалы, диагностика, замеры и проверки](evidence.md#ev-direct-protection-1229) · [Основной текст руководства](../README.md#discovery-и-каталог)

<a id="status-verify"></a>

## Требует проверки

<a id="verify-matrix"></a>

### VERIFY-MATRIX · Холодная матрица и самостоятельный контроль приложения

Сохранены холодные, повторные, накопленные и Playwright-прогоны разных сборок. В историческом срезе 7 декабря семь сценариев получили 3/3, Discord проверялся по UI. Для текущего релиза очистить каталог один раз, выполнить полную матрицу три раза и считать принятым ресурс с минимум двумя полными успехами. Для YouTube нужен playback, для Discord — вход, обновление, двусторонний голос и stream, для Telegram — отдельно MTProto и медиа. Раздельно фиксируются CAPTCHA, авторизация, DNS-политика, внешний HTTP-отказ и неполное тело. [Матрица 7 декабря](evidence.md#ev-cm-00) · [Ограничения](evidence.md#ev-cm-01) · [Матрица 0040](evidence.md#ev-w2-16) · [Критерии приёмки](evidence.md#ev-w1-21)

<a id="verify-ech"></a>

### VERIFY-ECH · Холодное создание и перенос рецепта в поле

На временных планах A/B часть проб не дала факта применения. В обновлённом полевом окружении сохранённый семейный план уже покрывал часть ECH-целей и холодная генерация не запускалась. Для закрытия требуются чистая клиентская сессия, контролируемый исходный каталог, реальный триггер холодного рецепта, `APPLIED`, полезный ответ клиента и повтор на новой совместимой цели. [Page-level A/B](evidence.md#ev-w1-26) · [Полевые проверки 8 декабря](evidence.md#ev-w1-37)

<a id="verify-video-source"></a>

### VERIFY-VIDEO-SOURCE · Ограничение самого видеосервера

Отдельного `SourceLimited` в итогах Discovery нет. Источник с быстрыми TCP ACK и медленной выдачей требует отделения от обрыва доступа. В исторических источниках фигурируют 2,9 с до данных и порции 0,5–1,6 Мбит/с. Приёмка сравнивает контрольный узел, характер отдачи и проигрывание, отдельно для TCP и QUIC. [Исходы Discovery](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/discovery/outcomes.rs#L42) · [W1 №2](evidence.md#ev-w1-08) · [Открытые вопросы](evidence.md#ev-w1-34)

<a id="verify-tcp-tuple"></a>

### VERIFY-TCP-TUPLE · Память сетевого пути на TCP-кортеже

Повторное использование UDP-порта для QUIC уже измеряется отдельно. 600-секундный кэш endpoint→target помогает запоминать цель и не является измерением памяти конкретного TCP-кортежа. Нужно воспроизвести старый и свежий исходные порты при неизменных цели и профиле. Указанные в Wiki ~10 минут остаются гипотезой для этого провайдера и стенда. [Реестр QUIC](../../crates/r2o-controller/src/r2o_quic_http3.rs) · [W1 №6](evidence.md#ev-w1-12) · [S3](evidence.md#ev-w2-05)

<a id="verify-sni-case"></a>

### VERIFY-SNI-CASE · Контроль имени в другом регистре

Действующая схема сравнивает целевое имя и контрольное приветствие. Отдельная проба с другим регистром SNI не подтверждена просмотренными ветками. До изменения нужна проверка, что целевой сервер допускает выбранный регистр и что контроль помогает разделить зависимость от имени и адреса. [Контроль ClientHello](../../crates/r2o-controller/src/response.rs) · [W1 №8](evidence.md#ev-w1-14)

<a id="verify-probe-rate"></a>

### VERIFY-PROBE-RATE · Гипотеза о заморозке из-за темпа TLS-проб

Есть общие бюджеты, повторные попытки, задержки планировщика и ограничения очереди. Ветвей, подтверждающих предложенный в W2 лимит нового TLS-сеанса на пару имя/IP и переход именно в описанное состояние 120/600 с, не найдено. Аудит W2 опирался на код и Wiki. Нужен повтор на контролируемом стенде с фиксированным профилем, затем проверка влияния на холодную матрицу. [Raw-пробы](../../crates/r2o-controller/src/raw_probe.rs) · [W2 №3](evidence.md#ev-w2-24) · [Границы экспериментов](evidence.md#ev-w2-50)

<a id="verify-address-quarantine"></a>

### VERIFY-ADDRESS-QUARANTINE · Повторные адресные отказы в одном диапазоне

`R2oDeadAddressCache` учитывает адресные отказы. Предложение P1-3 объединять подтверждённые отказы для подсети или группы обратного DNS остаётся отдельной гипотезой. Приёмка требует минимум нескольких независимых адресов, проверки каждого нового endpoint и заведомо доступного контрольного адреса. Правило отклонения обобщения по одному отказу приведено в [REJECT-UNVERIFIED](#reject-unverified). [Кэш адресных отказов](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-controller/src/main.rs#L19752) · [Приоритет P1-3](evidence.md#ev-w2-42)

<a id="plat-ppe"></a>

### PLAT-PPE · Видимость аппаратно ускоренного потока (F3)

Правила PPE и диагностика присутствуют. Полевой критерий требует совместить LAN/WAN-трассы, счётчики PPE и NFQUEUE, ClientHello/QUIC Initial и полный результат клиента. Нужны новые и ранее ускоренные потоки, TCP/UDP, IPv4/IPv6, Ethernet/Wi‑Fi и IPoE/PPPoE при наличии. Статус правил показывает конфигурацию. Практическую видимость подтверждает сопоставленный поток. [Тракт PPE](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/iptables.rs#L637) · [Сценарий F3](evidence.md#ev-kp-01) · [Полевые ограничения](evidence.md#ev-pl-09)

<a id="plat-fastnat"></a>

### PLAT-FASTNAT · Возврат FastNAT и поведение NDM (F4)

Код сохраняет исходное значение, применяет 0, проверяет read-back и оставляет журнал при конфликте или ошибке. По публичным исходникам Keenetic `kernel-49` ([`nf_conntrack_standalone.c`](https://github.com/keenetic/kernel-49/blob/master/net/netfilter/nf_conntrack_standalone.c)) `nf_conntrack_fastnat` — целочисленный sysctl `proc_dointvec` для `nf_fastnat_control`; пустой или повреждённый `fastnat.saved` после прерывания записи блокировал `--platform down` ошибкой разбора числа и не давал службе запуститься. Теперь такой журнал сбрасывается, пустой sysctl восстанавливается записью сохранённого значения с обратным чтением, а запись журнала синхронизируется перед переименованием. Проверки на модели sysctl отделены от взаимодействия с оригинальным NDM, PPE и реальным WAN/PPPoE. Сравнить начальное состояние, старт, переподключение, остановку и повтор после ошибки в рамках одной загрузки. [Журнал FastNAT](https://github.com/t0fox/r2o/blob/a98a26adf56ab7e9e79f0132a79889f356f2fc93/crates/r2o-datapath/src/platform/keenetic.rs#L16) · [Сценарий F4](evidence.md#ev-kp-02) · [Границы QEMU](evidence.md#ev-kp-03)

<a id="verify-nfq"></a>

### VERIFY-NFQ · Сравнение ресурсоёмкости, PORTS и памяти

В MIPSEL-снимке наблюдались занятое ядро, срабатывание ограничителя NFQUEUE, 100–150 с ожидания в очереди и устаревший отчёт. В ARM64 измерялись последствия изменения mark и позднего HTTP-окна. Для сравнения работы на текущем выпуске нужны одинаковые порты, окно, нагрузка, ревизия, состояние каталога и ускорения. Раздельно приводить CPU, возраст пакета, потери, `RssAnon`/PSS и размер ELF. Суммарный RSS учитывает общие страницы несколько раз. Локальное сужение `PORTS` — проверяемый профиль, а не новый дефолт. [Счётчики](evidence.md#ev-nf-02) · [Замеры памяти](evidence.md#ev-nf-06) · [Порядок A/B](evidence.md#ev-nf-07) · [Платформенные замеры](evidence.md#ev-pl-10)

<a id="status-rejected"></a>

## Отклонено

<a id="reject-wssize"></a>

### REJECT-WSSIZE · Изменение объявленного TCP-окна

`wssize` и его производные исключены правилами проекта. Историческая оценка фиксирует стоимость наблюдения всех ACK, ограничение скорости длительной передачи и отсутствие SNI на первом SYN. Диагностику малых окон ведёт [TLS-SHORT-HELLO](#tls-short-hello). [Аргументы и оценки](evidence.md#ev-w1-06) · [Правила проекта](../../AGENTS.md#база-знаний-zapret-wiki)

<a id="reject-budget"></a>

### REJECT-BUDGET · Универсальный потолок 60 с и 24 пробы

Правка `e6304ad` отменена в `05c8b96`. Открытая задача — подтвердить выигрыш раннего пути и ограничителей на одинаковом каталоге и измеренной нагрузке. [Отмена](https://github.com/t0fox/r2o/commit/05c8b96) · [Риски сравнения выпусков](evidence.md#ev-w2-37) · [Ограничения реализации](evidence.md#ev-w2-48)

<a id="reject-unverified"></a>

### REJECT-UNVERIFIED · Обобщение без совместимой области и повторной проверки

Отброшены хардкод GGC-имён, пропуск подсети по одному отказу, признание группы по одному неподтверждённому успеху и установка только по IP без сверки контекста. Удалённое похожее имя и похожий TLS-профиль рассматриваются как подсказки для выбора проверки, итог новой цели учитывается отдельно. Уточнение 10 декабря: для точной привязки это правило пока не выполнено — одиночный probe-успех сразу пишет `level: 3`, см. [DISC-SINGLE-PROOF](#disc-single-proof). [Ограничения раннего выбора](evidence.md#ev-w2-19) · [Границы группового опыта](evidence.md#ev-w2-48)

### RX-FOLLOWUP · Повтор после короткого ответа и смена адреса

Реализация поверх `e34cb8a`, полевая приёмка открыта. Повторный поток наблюдается отдельно. При признаках новой остановки контроллер передаёт текущий адрес парному измерителю. Усиление сигнала по счётчикам не даёт права подтверждать стратегию или переносить результат между IP. [Сценарии и границы проверки](evidence.md#ev-rx-followup-1223).

В `59970f6` добавлен [повтор после позднего RST](evidence.md#ev-client-rechecks-1227).
Если активная проверка не дала определённого результата, счётчики клиента
могут запустить наблюдение за следующим соединением с тем же адресом.
При смене адреса этот сигнал не переносится. Полевая приёмка открыта.

<a id="disc-final-review-1229"></a>

### DISC-FINAL-REVIEW-1229 · Финальная доработка Discovery по ревью `ccc622c`

Семь этапов выполнены отдельными коммитами: `1655a52` (ожидание определения сети для обучения), `e38b76c` (событийное ожидание основного цикла), `63f6af7` (курсоры объёмного поиска только после пробы), `e2b0ddb` (эффективный приоритет, паузы и адаптивный допуск), `851f032` (границы и инвалидация `fast_deferred`), `fdf56d2` (сроки установок и резерв очистки IPC), `45bc9f6` (бенчмарк на фактических настройках), плюс стабилизирующие исправления `64322f3`, `f4c9f7b`, `bf8ef01`, `d7d8a61`, `a9a9be4`, `89e0e55`. У каждого этапа свой `.changes/*.json`, регрессионные тесты и записи в [доказательствах](evidence.md#ev-disc-final-review-1229).

- **WAN и обучение.** Наблюдения домена и объёмной истории при холодном `network_scope` ждут определения сети в ограниченной очереди (64 записи на историю/состояние), переносятся после прогрева только при том же поколении WAN и отбрасываются при его смене. Поиск существующих записей, tombstone и завершение проверки учитывают `network_id`. Тесты `pending_domain_observation_resolves_after_network_known_and_checks_generation`, `pending_network_observation_survives_cold_cache_and_checks_generation`, `existing_volume_record_is_not_reused_for_another_network`, `group_record_cold_network_waits_for_scope_and_keeps_observation`; сетевые тесты `learned_group_is_available_for_syn_candidate` и `group_record_confirmed_uses_probe_path_and_registrable_suffix` больше не зависят от гонки прогрева.
- **Событийная архитектура.** Основной цикл ждёт `poll` по сокету, wake-сокету, отдельному wake HTTPS и `POLLOUT` при непустой очереди записи; таймаут равен ближайшему сроку ACK/проб/TTL/обслуживания с аварийным запасом 5 с (25/250 мс только при отсутствии wake-сокета). Результаты Discovery, HTTP, QUIC, позднего RX и DNS-проверки будят цикл уведомлением. Убраны безусловные 25/100/250 мс и проверка `next_shape_prune` по фиксированному таймеру; тесты `event_wait_uses_nearest_future_deadline_and_idle_fallback`, `extra_https_wake_fd_wakes_poll_without_consuming_socket`, `buffered_worker_wake_is_drained_without_repeated_poll_wakeup`, существующий `queued_discovery_command_wakes_control_without_consuming_a_socket_frame`.
- **Volume Discovery.** Курсор наблюдения сдвигается только на число фактически проверенных кандидатов (`fail_observation_search_after`), пропуск без задачи не меняет курсор (`skip_observation_search`), курсоры ECH RX и объёмной лестницы разделяют локальный скан и сохранённую позицию только после реальной пробы; проверки границы учитывают `network_id`, а локальные ошибки подготовки не штрафуют историю. Тест `observation_cursor_advances_only_by_actually_probed_candidates` и существующий `ech_rx_cursor_advances_only_after_an_actual_probe`.
- **Планировщик и адаптивный допуск.** Эффективный приоритет с aging (шаг от фактических 15 с − 5 с = 10 с) передаётся в `R2oMeasurementGate`; пауза сдвигает и дедлайн, и `queued_at`, не увеличивая возраст; при перегрузке приостанавливаются фон и полноценный Discovery, а не только фон. Оценка длительности пробы ведётся по EMA фактических завершений; задачи с просроченным/недостаточным бюджетом, не помещающиеся с учётом загрузки воркеров (кроме ActiveClient/FullDiscovery), и дубликаты не ставятся; FullDiscovery при нехватке слота/ресурса откладывается с сохранением бюджета и кандидатов. Пределы 15 с/1 с/8 задач/2 воркера не увеличены. Тесты `adaptive_admission_uses_budget_probe_duration_load_and_dedup`, `resource_pause_preserves_full_discovery_budget_and_age`, обновлённые тесты старения/пауз/срочных задач.
- **Fast Discovery.** `fast_deferred` ограничен 128 целями, 256 КиБ и TTL 10 минут, очищается при смене поколения WAN/маршрута и каталога; одна быстрая проба и cooldown сохранены. Тест `fast_deferred_cache_is_bounded_by_entries_bytes_ttl_and_invalidates`, существующие тесты одиночной пробы/cooldown.
- **IPC.** Отложенные установки имеют абсолютный срок, не ставятся после срока и отбрасываются из очереди до отправки, если кадр ещё не начат; для очистки зарезервировано 16 кадров/64 КиБ из прежних 64/256 КиБ, не начатые установки вытесняются, очистка коалесцируется в хвостовой кадр очистки, а ошибки очереди не завершают основной цикл. Тесты `expired_deferred_install_is_not_sent_and_cleanup_survives_full_install_queue`, существующие тесты границ/порядка, `early_tcp_install_timeout_cleans_probe_and_releases_syn`.
- **Бенчмарк и замеры.** `scripts/queue_limit_bench.rs` переписан под фактические константы: 900 мс бюджет ранней пробы и просрочки, 15 с/5 с/1 с и aging 10 с, Fast deferred, резерв IPC, пробуждения, простой/холодный старт, CPU/RSS/PSS (PSS на Windows недоступен) и аллокации; модели до/после на одинаковой нагрузке. Результаты и ограничения — в [записи о проверках](evidence.md#ev-disc-final-review-1229). Реальные CPU/RSS/PSS контроллера на роутере, холодная матрица и полевая приёмка Keenetic/OpenWrt остаются невыполненными в этом окружении и не заявляются.

<a id="disc-review-ec0c467"></a>

### DISC-REVIEW-EC0C467 · Доработка Discovery по ревью `ec0c467`

**Реализовано 29 декабря.** Семь этапов выполнены отдельными коммитами: `1835a66` (затухание EMA, ограничение тайм-аутов и контрольная проба), `837c427` (старение с учётом оценки пробы и сохранение приоритета до `MeasurementGate`), `edb5e4b` (срок каждого IPC-кадра перед отправкой), `ea39a2e` (ожидание уведомлений вместо `wait_timeout(0)`), `72e7e6a` (происхождение кандидатов и прогресс объёмного поиска по индексам генератора), `00358f0` (применение отложенных WAN-наблюдений через настоящий кеш сети), `9ee11c4` (событийный FIFO-бенчмарк и глобальные процентили), плюс `9834e1b` (ограничение тестового помощника `observe`) и `fd771da` (исправление ожидаемой маски проверенных индексов). У каждого этапа свой `.changes/*.json`, регрессионные тесты и записи в [доказательствах](evidence.md#ev-disc-review-ec0c467).

- **Fast Discovery.** `R2oFamilyProbeStats` ограничивает вклад тайм-аута типичной стартовой оценкой, а обычную оценку — долей бюджета приоритета (`3/4` для Fast), поэтому первая проба 1001 мс не закрывает последующие проверки; устаревшая EMA затухает с полупериодом 15 секунд. При исчерпанной оценке и свободных воркерах допускается контрольная проба с интервалом не чаще бюджета Fast/шага 5 с; её успешный результат пересчитывает оценку. Тест `slow_fast_probe_does_not_self_block_and_control_probe_restores_admission`.
- **Планировщик.** Старение использует фактические бюджет задачи и оценку стоимости пробы: максимум достигается, когда до дедлайна остаётся две оценки (15 с и 5 с — к 5-й секунде, остаток 10 с), поэтому фон успевает получить слот до строгого отклонения `remaining <= estimate`. Вычисленный эффективный приоритет сохраняется из выбора задачи до вызова `R2oMeasurementGate`. Тесты `family_recovery_aging_prevents_background_starvation`, `family_recovery_queue_orders_priorities_and_protects_from_starvation`, `resource_pause_preserves_full_discovery_budget_and_age`.
- **IPC.** `flush_deferred_nonblocking` и `write_command_until` проверяют `expires_at` каждого ещё не начатого кадра непосредственно перед отправкой; частично записанный кадр дописывается целиком, а ошибка на отложенном кадре больше не закрывает сокет и не теряет очистку. `write_command` при непустой очереди делает только неблокирующий слив и возвращает `WouldBlock`, не задерживая основной цикл. Тесты `write_command_until_rechecks_expiry_after_slow_frame_and_keeps_cleanup`, `write_command_until_timeout_preserves_partial_frame_and_cleanup`, `write_command_does_not_block_on_backlogged_deferred_queue` (Unix-сокеты с задержками 100/150 мс и TTL 40 мс).
- **CPU и события.** Воркер семейных проверок ждёт только ближайший срок доступной работы, а при полной паузе или занятом фоновом слоте — уведомления без таймаута, без `wait_timeout(0)` и пробуждений по просроченным приостановленным задачам. Вход в паузу будит воркеры один раз; проверка давления выполняется не чаще интервала измерения ресурсов (1 с) вместо четырёх пробуждений в секунду. Тест `paused_family_work_waits_for_state_change_instead_of_zero_timeout`.
- **Volume Discovery.** Кандидат получил явные `origin` (`Catalog`/`VolumeGenerated`/`VolumeRecord`), `generator_index` и `generator_len`; результат задачи передаёт массив фактически проверенных сгенерированных индексов, история хранит курсор и маску текущего цикла. Каталожные кандидаты не двигают курсор генератора; отмена, перепланирование и возобновление не пропускают и не повторяют проверенные варианты, полный цикл сбрасывает маску. Тесты `volume_search_progress_uses_source_indices_and_survives_cancel_and_replan`, `client_volume_observation_builds_ech_background_search_without_catalog`, `volume_network_search_rotates_candidates_and_checks_ech_record`.
- **WAN и обучение.** Очереди `pending_network` в `DomainState` и `R2oVolumeNetworkHistory` разбираются на месте без `mem::take` и пересборки на каждом событии; проверяются поколение WAN, TTL (60 с у домена, TTL истории у объёмных наблюдений) и область сети. Воркер `network_scope` будит основной цикл после заполнения кеша, поэтому отложенные наблюдения применяются без периодического опроса. Тесты используют настоящий ограниченный кеш сети (`r2o_network_scope_test_seed_cache`, `UNKNOWN → известная сеть`) без thread-local override: `pending_domain_observation_real_cache_unknown_to_known_checks_ttl_and_scope`, `pending_network_observation_real_cache_unknown_to_known_checks_ttl_and_scope`, обновлённый `apply_discovery_outcome_writes_budget_group_and_measure_path_like_c`.
- **Бенчмарк.** `scripts/queue_limit_bench.rs` моделирует раннюю пробу событийной FIFO-очередью с немедленным запуском следующей задачи при освобождении воркера, каждый исход учитывается ровно один раз (проверки `assert_eq!`), p50/p95 считаются по объединённым исходным измерениям. Модель семейного планировщика согласована с новыми константами старения и давлением 1 с; добавлены фазы холодного и повторного Discovery, подсчёт событийных пробуждений и измерение CPU/RSS/PSS/аллокаций. [Замеры и ограничения](evidence.md#ev-disc-review-ec0c467).

<a id="disc-review-71f6159"></a>

### DISC-REVIEW-71F6159 · Доработка Discovery по ревью `71f6159`

**Реализовано 29 декабря.** Семь правок выполнены отдельными коммитами: `2ca600d` (свободные слоты допуска и старение коротких задач), `3100d6c` (ожидающий фон, разделение pending/running и накопленный приоритет при вытеснении), `139118e` (неблокирующий IPC через `POLLOUT` и сохранение команд каталога), `bb0fb00` (пауза и уведомление под одним mutex; тест помечен Unix-сборкой в `79b0e4b`), `f605ca6` (локальные ошибки объёмного поиска нейтральны и не двигают курсор), `7653ed9` (детерминированная подготовка известной сети в WAN-тесте), `293bc45` (вместимость очереди в бенчмарке 8 ожидающих + 2 выполняющихся), плюс уточнения тестов `f72e3cd` и `3b352ad`. У каждого поведенческого этапа свой `.changes/*.json`, регрессионные тесты и записи в [доказательствах](evidence.md#ev-disc-review-71f6159).

- **Fast Discovery и адаптивный допуск.** `r2o_family_admission_required` считает реально свободные слоты воркеров: `free = workers - running`, при `queued < free` ожидание равно нулю, иначе добавляются волны `1 + (queued - free) / workers`. При двух воркерах, одном занятом и оценке 510 мс задача с бюджетом 1000 мс проходит. Свежая задача с `age == 0` больше не получает возрастную надбавку мгновенно; для короткого бюджета окно старения сжимается до половины допустимого времени ожидания, поэтому свежий Fast имеет приоритет 2, а не 6, а для 15 с и 5 с прежнее окно 5 с сохранено. Тесты `family_admission_counts_really_free_workers_and_fresh_fast_is_not_boosted`, обновлённый `adaptive_admission_uses_budget_probe_duration_load_and_dedup`.
- **Планировщик и фон.** Мягкая отмена поступления срочной задачи применяется только к выполняющимся фоновым задачам (pending определяется по очереди под mutex) и только если их накопленный эффективный приоритет ниже входящего; ожидающие фоновые задачи не отменяются. `R2oFamilyActiveCancel` хранит `queued_at`/`deadline`, поэтому вытеснение из полной очереди и отмена сравнивают эффективный приоритет с учётом старения, сохраняя более старую фоновую работу. Тесты `urgent_task_does_not_cancel_full_discovery_of_another_target`, обновлённый `urgent_task_cancels_background_and_background_requeues_remaining`, `aged_background_keeps_priority_against_fresh_cancellation_and_eviction`.
- **IPC.** Убрана блокирующая запись с `set_write_timeout`: `write_command_until` и `write_command` отправляют через `send(MSG_DONTWAIT | MSG_NOSIGNAL)`, при `WouldBlock` ждут `POLLOUT` через `poll` до ближайшего из дедлайна команды и индивидуального `expires_at` переднего кадра. Неначатая просроченная установка отбрасывается, частично записанный кадр дописывается с сохранением смещения, зарезервированное место и коалесцирование очистки сохранены. `write_command` при занятом сокете ставит команду в ограниченную очередь и возвращает `Ok`, поэтому команды синхронизации каталога не пропускаются; частично отправленный новый кадр при ошибке очереди или сокета закрывает соединение, чтобы не нарушить границы кадров. Тесты `expired_first_deferred_install_is_not_sent_after_read_delays` (задержки чтения 100/150 мс, TTL 40 мс, первая установка в очереди), обновлённый `write_command_does_not_block_on_backlogged_deferred_queue`, существующие проверки порядка, сроков и тайм-аута.
- **Пауза и Condvar.** `r2o_set_background_throttle` меняет `background_throttle_tick`, `background_paused` и вызывает `notify_all()` под тем же mutex `jobs.0`, который удерживает воркер между проверкой флага и входом в `wait`; освобождение `background_active` и `notify_one()` также выполняются под этим mutex. Тест `background_pause_changes_state_and_notifies_under_jobs_mutex`.
- **Volume Discovery.** Ошибки подготовки плана, открытия сокета (`BoundTcpProbe::open`), `random_id`, `encode_set_name_probe`, локальных управляющих команд и снимка ClientHello классифицируются как `LocalLimit`/`Procedure`/`Deadline` и остаются нейтральными для истории. `attempted_candidates` и `probed_generated` записываются только для информативной проверки; при локальной ошибке курсор и маска объёмного поиска не сдвигаются. Тест `volume_local_errors_are_neutral_and_do_not_advance_cursor`.
- **WAN-тест.** `apply_discovery_outcome_writes_budget_group_and_measure_path_like_c` для основного сценария заранее заполняет настоящий ограниченный кеш сети известным идентификатором и проверяет отсутствие отложенных наблюдений, а холодный переход `UNKNOWN → известная сеть` остаётся отдельным явным сценарием; результат больше не зависит от скорости фонового прогрева.
- **Бенчмарк.** `simulate_discovery_batch` проверяет предел ожидающей очереди отдельно от выполняющихся воркеров (8 + 2) и считает допуск по свободным слотам, как production. Синтетический холодный сценарий на 64 целях с интервалом 250 мс изменился с admitted 56 / overflow 8 / p95 3700 мс на admitted 58 / overflow 6 / p95 4190 мс; повторный сценарий остался 64 / 0 / p95 450 мс. [Замеры и ограничения](evidence.md#ev-disc-review-71f6159).

<a id="autostart-recovery"></a>

### AUTOSTART-RECOVERY · Восстановление автозапуска после перезагрузки

**Первопричины.** `S99r2o start` выполнял запуск один раз и при временной неготовности `/opt`, firewall или NFQUEUE завершался до запуска остальных компонентов. OpenWrt `boot_wait` вызывал `supervise` раз в 60 секунд и скрывал ошибки, на Keenetic повторного восстановления не было, а `r2o-log-maintenance.sh` раз в минуту дублировал `recover-controller`. Проверка готовности не различала временную и постоянную ошибку, `start` не поднимал панель и планировщики при отказе движка, NDM и интерфейсные события не будили восстановление, а `mkdir`-блокировки служб после перезагрузки опирались только на PID и 300-секундный тайм-аут. `update-start` не обновлял системные файлы интеграции, поэтому старый `openwrt-init` оставался после смены выпуска.

**Реализовано 29 декабря.** В `r2o-manager` добавлен модуль `boot`: `boot-supervise` держит единственный экземпляр через `File::try_lock`, учитывает `boot_id`, применяет ограниченный backoff 1/2/4/8/15/30 секунд с немедленным пробуждением по событиям `inotify`/`poll`, коалесцирует серии событий в устойчивом состоянии, пишет компактный `boot-status.json` и диагностику `boot-status`, а постоянные ошибки конфигурации и несовместимый адаптер не перезапускает до изменения config или слота. `S99r2o boot-recover` возвращает `ready/retry/idle/failed` с этапом и причиной: проверяет фактические процессы, привязку NFQUEUE, сокеты, firewall, свежесть heartbeat панели и Telegram, перезапускает только неисправные datapath/controller/firewall/panel, а планировщики и панель запускает независимо от временных проблем движка. `service_lock` и `lock.reap` распознают блокировки прежней загрузки по `boot_id` и `start_ticks`; NDM/`usb-rps-refresh`/firewall-события только обновляют wake-файл и завершаются успешно. На Keenetic адаптер запускает отдельный супервизор с pid-файлом и журналом, `engine-stop` оставляет его в idle, `stop`/`update-stop` завершают, а `r2o-log-maintenance.sh` больше не дублирует восстановление контроллера. `openwrt-init` после готовности `/opt` передаёт управление `boot-supervise` с fallback на прежний `supervise` после отката, а `update-start` обновляет принадлежащие R2O файлы интеграции через `integration_matches`/`replace`/`record`, не перезаписывая изменённые владельцем, и перезапускает procd-экземпляр. [Проверки и ограничения](evidence.md#ev-autostart-recovery).
