//! Конфигурация tg-ws-proxy-rs.
//!
//! Настройки считываются из аргументов CLI. Каждый флаг также имеет соответствующую резервную
//! переменную среды (например, `--port` → `TG_PORT`). Это делает развертывание Docker/systemd
//! тривиальным без файла конфигурации.

use std::collections::HashMap;
use std::fmt;
use std::net::UdpSocket;
use std::sync::OnceLock;

use clap::{Parser, ValueEnum};

use crate::crypto;
use crate::outbound::OutboundConnector;

// ─── IP-адреса Telegram DC по умолчанию ──────────────────────────────────────────── Это
// «резервные» адреса, используемые, когда контроллер домена не указан в `--dc-ip` или когда
// маршрутизация WebSocket не   удалась, и мы должны вернуться к TCP.
const DEFAULT_DC_IPS: &[(u32, &str)] = &[
    (1, "149.154.175.50"),
    (2, "149.154.167.51"),
    (3, "149.154.175.100"),
    (4, "149.154.167.91"),
    (5, "149.154.171.5"),
    (203, "91.105.192.100"),
];

// Номера контроллеров домена, которые переназначаются на другой контроллер домена для выбора домена
// WebSocket. DC 203 («тестовый» DC) рассматривается как DC 2 для соединений через веб-сокет.
const DC_OVERRIDES: &[(u32, u32)] = &[(203, 2)];

// Неявные цели `--dc-ip`, используемые, когда пользователь не настроил ни `--dc-ip`, ни
// маршрутизацию Cloudflare.
const DEFAULT_DC_IP_TARGETS: &[(u32, &str)] = &[(2, "149.154.167.220"), (4, "149.154.167.220")];

pub fn default_dc_ips() -> HashMap<u32, String> {
    DEFAULT_DC_IPS
        .iter()
        .map(|(dc, ip)| (*dc, ip.to_string()))
        .collect()
}

/// Встроенный запасной IP для `dc`, без построения всей карты.
pub fn default_dc_ip(dc: u32) -> Option<&'static str> {
    DEFAULT_DC_IPS
        .iter()
        .find_map(|(id, ip)| (*id == dc).then_some(*ip))
}

pub fn default_dc_overrides() -> HashMap<u32, u32> {
    DC_OVERRIDES.iter().copied().collect()
}

/// Контроллер домена, имя хоста WebSocket которого следует использовать для `dc`.
///
/// Прямой поиск по таблице переопределений (с одной записью), поэтому путь для каждого соединения
/// не создает и не выбрасывает весь `HashMap` — см. [`default_dc_overrides`] для самого
/// сопоставления.
pub fn websocket_dc(dc: u32) -> u32 {
    DC_OVERRIDES
        .iter()
        .find_map(|(from, to)| (*from == dc).then_some(*to))
        .unwrap_or(dc)
}

// ─── Конфигурация восходящего прокси-сервера MTProto ──────────────────────────────────────────

/// Восходящий прокси-сервер MTProto, к которому можно вернуться в случае сбоя пути WebSocket.
#[derive(Clone, Debug)]
pub struct MtProtoProxy {
    pub host: String,
    pub port: u16,
    /// Секрет прокси-сервера в шестнадцатеричном формате, как он представлен в ссылке `tg://proxy`.
    /// Может быть 32 шестнадцатеричных символа (16 байт, простой секрет) или 34 шестнадцатеричных
    /// символа (17 байт) с 1-байтовым префиксом индикатора режима: `dd` = дополненный промежуточный
    /// элемент, `ee` = FakeTLS. Байт префикса удаляется перед получением ключа — только конечные 16
    /// байтов используются в качестве фактического криптографического ключа.
    pub secret: String,
    secret_key: Vec<u8>,
    faketls_hostname: Option<String>,
}

impl MtProtoProxy {
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }

    pub fn faketls_hostname(&self) -> Option<&str> {
        self.faketls_hostname.as_deref()
    }
}

/// Разберите тройку `HOST:PORT:SECRET`. Разделение справа обрабатывает IPv4/хосты домена; два
/// крайних правых двоеточия разделяют порт и секрет. Примечание. Адреса IPv6 в скобках (например,
/// `[::1]:443:secret`) не поддерживаются — вместо этого используйте имя хоста или адрес IPv4.
fn parse_mtproto_proxy(s: &str) -> Result<MtProtoProxy, String> {
    // rsplitn(3, ':') дает не более трех частей, справа налево: [секрет, порт, хост]
    let parts: Vec<&str> = s.rsplitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(format!("expected HOST:PORT:SECRET, got {:?}", s));
    }
    let secret = parts[0].to_string();
    let port: u16 = parts[1]
        .parse()
        .map_err(|_| format!("invalid port {:?}", parts[1]))?;
    let host = parts[2].to_string();

    let raw_secret =
        hex::decode(&secret).map_err(|_| format!("invalid hex secret {:?}", secret))?;
    let secret_key = crypto::secret_key(&raw_secret).to_vec();
    let faketls_hostname = crypto::faketls_hostname(&raw_secret)
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| "FakeTLS secret hostname must be valid UTF-8".to_string())?
        .map(ToOwned::to_owned);

    Ok(MtProtoProxy {
        host,
        port,
        secret,
        secret_key,
        faketls_hostname,
    })
}

// ─── Закрепление восходящего яруса ──────────────────────────────────────────────────

/// Одна ступень резервной лестницы, названная в честь CLI.
#[derive(Copy, Clone, PartialEq, Eq, Debug, ValueEnum)]
pub enum UpstreamTier {
    /// Направьте WebSocket к цели `--dc-ip` контроллера домена (пул, новое подключение; выполняется
    /// с первой попытки, когда установлен `--fronting-domain`).
    Ws,
    /// Туннель Cloudflare Worker TCP (`--cf-worker-domain`).
    Cfworker,
    /// WebSocket с прокси-сервером Cloudflare (`--cf-domain` / `--default-domains`).
    Cfproxy,
    /// Восходящий прокси-сервер MTProto (`--mtproto-proxy`).
    Mtproto,
    /// Необработанный TCP: 443 в постоянный ток.
    Tcp,
}

impl fmt::Display for UpstreamTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            self.to_possible_value()
                .expect("no skipped variants")
                .get_name(),
        )
    }
}

// ─── CLI / конфигурация env-var ───────────────────────────────────────────

/// Разберите пару `DC:IP`, например `2:149.154.167.220`.
fn parse_dc_ip(s: &str) -> Result<(u32, String), String> {
    let (dc_s, ip_s) = s
        .split_once(':')
        .ok_or_else(|| format!("expected DC:IP, got {s:?}"))?;

    let dc: u32 = dc_s
        .parse()
        .map_err(|_| format!("invalid DC number {dc_s:?}"))?;

    // Проверьте строку IP-адреса.
    let _: std::net::IpAddr = ip_s
        .parse()
        .map_err(|_| format!("invalid IP address {ip_s:?}"))?;

    Ok((dc, ip_s.to_string()))
}

pub(crate) const DEFAULT_TRANSPARENT_MARK: u32 = 0x01000000;

#[derive(Parser, Clone, Debug)]
#[command(
    name = "tg-ws-proxy",
    version,
    about = "Telegram MTProto WebSocket Bridge Proxy",
    long_about = "Local MTProto proxy that tunnels Telegram Desktop traffic \
                  through WebSocket connections to Telegram DCs.\n\
                  Useful on networks where raw TCP to Telegram is blocked."
)]
pub struct Config {
    #[arg(skip)]
    pub router: Option<std::sync::Arc<dyn crate::router::RouterPolicy>>,
    /// Порт для прослушивания.
    #[arg(long, default_value = "1443", env = "TG_PORT")]
    pub port: u16,

    /// Хост/IP-адрес для привязки. Если этот параметр опущен, прокси-сервер связывает `0.0.0.0`,
    /// если IP-адрес LAN может быть определен автоматически (поэтому адрес, объявленный в
    /// прокси-ссылке, действительно доступен), в противном случае он возвращается к `127.0.0.1`.
    #[arg(long, env = "TG_HOST")]
    pub host: Option<String>,

    /// Перехватывайте соединения LAN с контроллерами домена Telegram с помощью TPROXY (только для Linux).
    #[arg(long, env = "TG_TRANSPARENT", conflicts_with_all = ["socks_enabled", "listen_faketls_domain", "check_listener"])]
    pub transparent: bool,

    /// Добавьте прослушиватель Linux TPROXY рядом с MTProto, используя отдельный порт.
    #[arg(long, env = "TG_TRANSPARENT_PORT", conflicts_with = "transparent", value_parser = clap::value_parser!(u16).range(1..))]
    pub transparent_port: Option<u16>,

    /// Интерфейсы LAN для --transparent. Повторите или укажите список, разделенный запятыми.
    #[arg(
        long,
        env = "TG_TRANSPARENT_INTERFACE",
        value_delimiter = ',',
        default_value = "br-lan"
    )]
    pub transparent_interface: Vec<String>,

    /// Метка межсетевого экрана для прозрачного перехвата. Используйте один неиспользуемый бит в
    /// десятичном формате или шестнадцатеричном формате с префиксом 0x.
    #[arg(long, value_name = "MARK", env = "TG_TRANSPARENT_MARK",
        default_value_t = DEFAULT_TRANSPARENT_MARK, value_parser = parse_transparent_mark)]
    pub transparent_mark: u32,

    /// Также перехватывайте точные метки входящих пакетов (например, mwan3 WAN). Повторите или
    /// разделите запятыми.
    #[arg(long, value_name = "MARK", env = "TG_TRANSPARENT_ALLOW_MARK",
        value_delimiter = ',', value_parser = parse_firewall_mark)]
    pub transparent_allow_mark: Vec<u32>,

    /// Включите отдельный неаутентифицированный прослушиватель SOCKS5 только для Telegram.
    #[arg(long, env = "TG_SOCKS_ENABLED")]
    pub socks_enabled: bool,

    /// SOCKS5 привязать IP. Сохраняйте петлю при использовании локальной службы маршрутизации
    /// маршрутизатора.
    #[arg(long, default_value = "127.0.0.1", env = "TG_SOCKS_HOST")]
    pub socks_host: std::net::IpAddr,

    /// SOCKS5 Порт TCP (отдельный от прослушивателя MTProto).
    #[arg(long, default_value = "1080", env = "TG_SOCKS_PORT")]
    pub socks_port: u16,

    /// Дополнительные сопоставления мест назначения SOCKS со знаком DC:IP (отрицательный DC =
    /// носитель). Они идентифицируют адресаты клиентов независимо от переопределений восходящего
    /// --dc-ip.
    #[arg(long, value_parser = crate::inbound::socks::parse_dc_mapping,
        value_delimiter = ',', allow_hyphen_values = true, env = "TG_SOCKS_DC")]
    pub socks_dc: Vec<crate::inbound::socks::DcMapping>,

    /// Секреты прокси-сервера MTProto (по 32 шестнадцатеричных символа каждый). Можно указать
    /// несколько раз или в виде списка, разделенного запятыми. Если он не указан, генерируется
    /// случайный секрет.
    #[arg(long = "secret", value_delimiter = ',', env = "TG_SECRET")]
    pub secrets: Vec<String>,

    /// Принимайте входящие клиенты Telegram, использующие камуфляж `ee` FakeTLS с этим именем хоста
    /// SNI. Сгенерированная прокси-ссылка будет использовать `secret=ee<key><hosthex>`.
    #[arg(long = "listen-faketls-domain", env = "TG_LISTEN_FAKETLS_DOMAIN")]
    pub listen_faketls_domain: Option<String>,

    /// Ретранслируйте FakeTLS ClientHello, который не прошел проверку (неправильный секретный код,
    /// неверный SNI, подпись слишком далеко от наших часов, воспроизведен) на реальный сайт домена
    /// FakeTLS на порту 443 вместо закрытия соединения, чтобы активный исследователь видел этот
    /// сайт, а не прокси-сервер, который зависает.
    ///
    /// По умолчанию отключено: каждое ретранслируемое соединение требует дополнительного исходящего
    /// сокета и двух буферов 16 KiB на весь срок его существования.
    #[arg(long = "faketls-mask", env = "TG_FAKETLS_MASK")]
    pub faketls_mask: bool,

    /// Сколько принятых случайных сообщений клиента FakeTLS нужно помнить, чтобы обнаружить
    /// повторные приветствия. Запись сохраняется в течение 241 с (вдвое больше временного окна
    /// ±120 с плюс одна); когда кэш заполнен, самые старые записи удаляются раньше, и повторение
    /// удаленного приветствия больше не перехватывается. Каждая запись занимает около 150 байт.
    #[arg(
        long = "faketls-replay-cache-size",
        default_value = "4096",
        env = "TG_FAKETLS_REPLAY_CACHE_SIZE"
    )]
    pub faketls_replay_cache_size: usize,

    /// Целевой IP-адрес для DC, например. `--dc-ip 2:149.154.167.220`. Повторение DC выбирает его
    /// последнюю цель с доступным локальным маршрутом. По умолчанию: DC 2 и DC 4 → 149.154.167.220.
    #[arg(long = "dc-ip", value_name = "DC:IP", value_parser = parse_dc_ip)]
    pub dc_ip: Vec<(u32, String)>,

    /// Размер буфера отправки/получения сокета в KiB.
    ///
    /// На данный момент не имеет эффекта — принято для обратной совместимости с существующими
    /// командными строками и развертываниями `TG_BUF_KB`. Буферы реле имеют фиксированный размер,
    /// выбранный для того, чтобы уменьшить занимаемую площадь на каждое соединение на устройствах с
    /// малым объемом памяти.
    #[arg(long = "buf-kb", default_value = "256", env = "TG_BUF_KB")]
    pub buf_kb: usize,

    /// Количество предварительно прогретых соединений WebSocket на DC.
    #[arg(long = "pool-size", default_value = "4", env = "TG_POOL_SIZE")]
    pub pool_size: usize,

    /// Максимальное количество одновременных клиентских подключений. Если этот параметр опущен,
    /// безопасное значение вычисляется автоматически на основе ограничения мягкого файлового
    /// дескриптора процесса (ulimit -n): max_connections = (fd_limit - reserved_fds) / 2, где
    /// reserved_fds охватывает пул, сокет прослушивателя и накладные расходы времени выполнения.
    /// Установите это явно, только если вам нужно переопределить автоматически вычисленное
    /// ограничение.
    #[arg(long = "max-connections", env = "TG_MAX_CONNECTIONS")]
    pub max_connections: Option<usize>,

    /// Включите подробное ведение журнала (DEBUG).
    #[arg(short, long, env = "TG_VERBOSE")]
    pub verbose: bool,

    /// Пропустить проверку сертификата TLS при подключении к Telegram. Соответствует поведению
    /// эталонной реализации Python. **Не используйте в ненадежных сетях, если не понимаете риски.**
    #[arg(long = "danger-accept-invalid-certs", env = "TG_SKIP_TLS_VERIFY")]
    pub skip_tls_verify: bool,

    /// Подавить весь вывод журналов (полезно на маршрутизаторах/встроенных устройствах).
    /// Переопределяет `--verbose`, если оба установлены.
    #[arg(short = 'q', long, env = "TG_QUIET")]
    pub quiet: bool,

    /// Запишите вывод журнала в этот файл вместо stderr. Строки журнала, записанные в файл, никогда
    /// не содержат цветовых кодов ANSI.
    #[arg(long = "log-file", value_name = "PATH", env = "TG_LOG_FILE")]
    pub log_file: Option<String>,

    /// Восходящий прокси-сервер MTProto, который можно попробовать в случае сбоя пути WebSocket.
    /// Формат: `HOST:PORT:SECRET` (32 шестнадцатеричных символа). Можно указать несколько раз.
    /// Несколько прокси-серверов опробуются по порядку, пока один из них не увенчается успехом.
    /// Через env: список, разделенный запятыми, например. `host1:443:sec1,host2:8888:sec2`.
    #[arg(
        long = "mtproto-proxy",
        value_name = "HOST:PORT:SECRET",
        value_parser = parse_mtproto_proxy,
        value_delimiter = ',',
        env = "TG_MTPROTO_PROXY"
    )]
    pub mtproto_proxies: Vec<MtProtoProxy>,

    /// IP-адрес для рекламы в сгенерированной ссылке `tg://proxy`. Полезно, когда прокси-сервер
    /// прослушивает `0.0.0.0` или `127.0.0.1`, но клиентам необходимо подключиться через
    /// определенный LAN или общедоступный IP-адрес. Если этот параметр опущен, прокси-сервер
    /// пытается автоматически обнаружить локальный IP-адрес без обратной связи; если это не
    /// удается, он возвращается к `--host`.
    #[arg(long = "link-ip", env = "TG_LINK_IP")]
    pub link_ip: Option<String>,

    /// Домен(ы) с прокси-сервером Cloudflare для альтернативной маршрутизации WebSocket.
    ///
    /// Если этот параметр установлен, прокси-сервер будет пытаться подключиться к контроллерам
    /// домена Telegram через CDN Cloudflare, используя субдомены `kws{N}.{cf-domain}`. Это
    /// позволяет обойти блокировки уровня ISP в диапазонах IP-адресов Telegram (распространено в
    /// России).
    ///
    /// Настройка: добавьте записи `kws1`–`kws5` A в свой Cloudflare DNS, указывающие на
    /// соответствующие IP-адреса Telegram DC, включите прокси-сервер оранжевого облака и установите
    /// для режима SSL/TLS значение **Гибкий**. Подробные инструкции см. в документации CfProxy.md.
    ///
    /// Несколько доменов можно указать в виде списка, разделенного запятыми. Они проверяются в
    /// указанном порядке (первый домен имеет наивысший приоритет).
    ///
    /// Прокси-сервер CF используется в качестве запасного варианта после сбоя прямого соединения
    /// WebSocket. Для контроллеров домена без `--dc-ip` используется резервный порядок Python:
    /// рабочий, обычный прокси-сервер CF, восходящие прокси, затем прямой TCP.
    #[arg(
        long = "cf-domain",
        value_name = "DOMAIN",
        value_delimiter = ',',
        env = "TG_CF_DOMAIN"
    )]
    pub cf_domains: Vec<String>,

    /// Домен Cloudflare Worker для резервного туннеля TCP.
    ///
    /// Worker принимает соединения WebSocket по адресу `/apiws` и открывает необработанное
    /// соединение TCP с IP-адресом Telegram DC, переданным в строке запроса. В отличие от
    /// `--cf-domain`, для этого не требуется владение зоной Cloudflare DNS.
    #[arg(
        long = "cf-worker-domain",
        alias = "cfproxy-worker-domain",
        value_name = "DOMAIN",
        value_delimiter = ',',
        env = "TG_CF_WORKER_DOMAIN"
    )]
    pub cf_worker_domains: Vec<String>,

    /// Наследие: попробуйте уровни Cloudflare, прежде чем использовать WebSocket.
    ///
    /// Продолжал работать — и был скрыт от документации — только для уже развернутых конфигураций
    /// (LuCI UCI `cf_priority`, `install.sh` системные модули с `TG_CF_PRIORITY`, существующие
    /// командные строки). Это сахар для `--pinned-upstream cfworker,cfproxy,ws,mtproto,tcp`; новые
    /// конфигурации должны использовать этот вывод напрямую.
    #[arg(long = "cf-priority", env = "TG_CF_PRIORITY", hide = true)]
    pub cf_priority: bool,

    /// Равномерно распределяйте соединения между несколькими прокси-доменами Cloudflare.
    ///
    /// Если задано несколько значений `--cf-domain`, каждое новое соединение начинается с другого
    /// домена CF в циклическом порядке вместо того, чтобы всегда сначала пытаться использовать
    /// первый домен. Остальные домены по-прежнему опробуются в качестве резервных в случае сбоя
    /// основного.
    ///
    /// Не имеет эффекта, если настроен только один домен CF.
    #[arg(long = "cf-balance", env = "TG_CF_BALANCE")]
    pub cf_balance: bool,

    /// Переоткрывать WSS-туннель Cloudflare Worker после стольких байт,
    /// полученных на предыдущем соединении, на границе пакета MTProto. 0 — выключено.
    #[arg(
        long = "cf-worker-chunk-bytes",
        env = "TG_CF_WORKER_CHUNK_BYTES",
        default_value_t = 0
    )]
    pub cf_worker_chunk_bytes: usize,

    /// Отключите мультиплексирование мультимедиа HTTP/2 через Cloudflare /api. Вместо этого уровень
    /// прокси-сервера Cloudflare использует WebSocket для мультимедиа.
    #[arg(long = "no-h2", env = "TG_NO_H2")]
    pub no_h2: bool,

    /// Обновите прокси-сервер Cloudflare и рабочие соединения через текстовый `ws://` (порт 80)
    /// вместо `wss://` (порт 443).
    ///
    /// Полезно, когда промежуточный блок TLS-MITM не   позволяет обновить WebSocket до Cloudflare,
    /// но простой HTTP проходит. Цена: запутанный поток MTProto передается по сети в
    /// незашифрованном виде — 8-байтовый `auth_key_id` в начале каждого кадра доступен для чтения,
    /// а уровень обфускации можно восстановить из захваченных байтов (#123), поэтому каждое
    /// соединение можно идентифицировать. Приемлемо для медиатрафика; не для текста.
    ///
    /// Применяется только к уровням `cfproxy` и `cfworker` — прямой путь WebSocket к Telegram
    /// всегда использует TLS.
    #[arg(long = "cf-disable-tls", env = "TG_CF_DISABLE_TLS")]
    pub cf_disable_tls: bool,

    /// Повторите попытку использования прокси-сервера Cloudflare WebSocket с истекшим временем
    /// ожидания через открытый текст HTTP на порту 80. Это предоставляет имя хоста HTTP и
    /// метаданные соединения MTProto на этом прыжке.
    #[arg(long, env = "TG_CF_HTTP_FALLBACK", conflicts_with = "cf_disable_tls")]
    pub cf_http_fallback: bool,

    /// Закрепите порядок восходящего уровня для подключений, не связанных с мультимедиа.
    ///
    /// Имена уровней, разделенные запятыми, используются в указанном порядке: `ws` (прямой
    /// WebSocket; требуется цель `--dc-ip` для контроллера домена), `cfworker` (туннель Cloudflare
    /// Worker), `cfproxy` (прокси-сервер Cloudflare), `mtproto` (восходящий прокси-сервер MTProto),
    /// `tcp` (необработанный TCP). :443). Пропущенные уровни никогда не опробуются для этого
    /// класса, и класс, каждый из перечисленных уровней которого терпит неудачу, отбрасывается, а
    /// не попадает в лестницу по умолчанию. Не установлено → порядок приоритетов по умолчанию (см.
    /// документы/Fallbacks.md).
    #[arg(
        long = "pinned-upstream",
        value_name = "TIERS",
        value_enum,
        value_delimiter = ',',
        env = "TG_PINNED_UPSTREAM"
    )]
    pub pinned_upstreams: Vec<UpstreamTier>,

    /// Закрепите порядок восходящего уровня для медиа-соединений — тех, чье рукопожатие MTProto
    /// запрашивает медиа-DC (отрицательный индекс DC), где клиенты Telegram уже размещают передачу
    /// фото/видео/файлов.
    ///
    /// Те же имена и семантика уровней, что и у `--pinned-upstream`; переопределяет его только для
    /// этого класса. Без него медиа-соединения наследуют `--pinned-upstream`.
    #[arg(
        long = "pinned-media-upstream",
        value_name = "TIERS",
        value_enum,
        value_delimiter = ',',
        env = "TG_PINNED_MEDIA_UPSTREAM"
    )]
    pub pinned_media_upstreams: Vec<UpstreamTier>,

    /// Предпочтительные пограничные IP-адреса Cloudflare для прокси-серверов CF и рабочих уровней
    /// CF (IPv4 или IPv6).
    ///
    /// Если этот уровень установлен, эти уровни набирают следующий из этих адресов вместо
    /// разрешения записи `kws{N}`/Worker, пропуская любой край, который мог бы назначить
    /// DNS/anycast. TLS SNI и HTTP `Host` по-прежнему используют настоящую запись, поэтому
    /// сертификаты и маршрутизация внутри Cloudflare не изменяются. Несколько IP-адресов
    /// перебираются по циклам (внутренние соединения и пополнение пула одинаково); обычно подается
    /// в результате сканирования задержек диапазонов Cloudflare для сетей, где назначенный край
    /// работает медленно или заблокирован.
    ///
    /// Применяется только к соединениям `--cf-domain`/`--default-domains` и `--cf-worker-domain`,
    /// но никогда — к Direct-WS (`--dc-ip`), восходящим прокси-серверам MTProto или резервному TCP.
    #[arg(
        long = "cf-ip",
        value_name = "IP",
        value_delimiter = ',',
        env = "TG_CF_IP"
    )]
    pub cf_ips: Vec<std::net::IpAddr>,

    // ── Ручки таймаута/перезарядки ────────────────────────────────────────
    /// Тайм-аут соединения WebSocket в секундах (обычный путь).
    #[arg(
        long = "ws-connect-timeout",
        default_value = "10",
        env = "TG_WS_CONNECT_TIMEOUT"
    )]
    pub ws_connect_timeout: u64,

    /// Тайм-аут соединения WebSocket в секундах, когда DC находится в режиме восстановления после
    /// сбоя (быстрый путь проверки, позволяет быстро восстановиться после изменения сети).
    #[arg(
        long = "ws-fail-probe-timeout",
        default_value = "2",
        env = "TG_WS_FAIL_PROBE_TIMEOUT"
    )]
    pub ws_fail_probe_timeout: u64,

    /// Секунды на отступление от WebSocket контроллера домена после сбоя соединения.
    #[arg(
        long = "ws-fail-cooldown",
        default_value = "30",
        env = "TG_WS_FAIL_COOLDOWN"
    )]
    pub ws_fail_cooldown: u64,

    /// Секунды на то, чтобы отступить от WebSocket контроллера домена после того, как все домены
    /// вернули перенаправление (WS внесен в черный список Telegram).
    #[arg(
        long = "ws-redirect-cooldown",
        default_value = "300",
        env = "TG_WS_REDIRECT_COOLDOWN"
    )]
    pub ws_redirect_cooldown: u64,

    /// Секунды, чтобы пропустить прямой путь WebSocket для адреса `--dc-ip`, для которого истекло
    /// время соединения TCP.
    ///
    /// Тайм-аут (а не отказ или перенаправление) — это то, как выглядит адрес, заблокированный DPI,
    /// и он не снимается в течение срока действия соединения — поэтому адрес переносится на долгое
    /// окно, и каждый клиент переходит прямо к уровням Cloudflare/upstream-proxy вместо того, чтобы
    /// сначала платить `--ws-connect-timeout`.
    ///
    /// Перешагивается, а не списывается: соединение, обнаруживающее, что все резервные уровни
    /// отключены, все равно повторно проверяет адрес, а первое успешное прямое соединение очищает
    /// время восстановления — поэтому окно, открытое мимолетным сбоем, не может никого застать
    /// врасплох. Когда окно заканчивается, фоновый зонд повторно проверяет адрес, прежде чем к нему
    /// будет отправлен обратно какой-либо клиент: ответ очищает время восстановления, следующий
    /// тайм-аут запускает новое окно. Для пропуска необходимо настроить резервный уровень; сама
    /// запись всегда сохраняется, так как пул ее читает, чтобы прекратить предварительное
    /// подключение к той же дырке. Соответствует `IP_FAIL_COOLDOWN` восходящего сервера
    /// tg-ws-proxy.
    #[arg(
        long = "ip-fail-cooldown",
        default_value = "3600",
        env = "TG_IP_FAIL_COOLDOWN"
    )]
    pub ip_fail_cooldown: u64,

    /// Тайм-аут чтения рукопожатия клиента MTProto в секундах.
    #[arg(
        long = "handshake-timeout",
        default_value = "10",
        env = "TG_HANDSHAKE_TIMEOUT"
    )]
    pub handshake_timeout: u64,

    /// Секунды без трафика в любом направлении перед закрытием клиентского сеанса (0 — отключает).
    #[arg(
        long = "client-idle-timeout",
        default_value = "900",
        env = "TG_CLIENT_IDLE_TIMEOUT"
    )]
    pub client_idle_timeout: u64,

    /// TCP тайм-аут резервного подключения в секундах.
    #[arg(
        long = "tcp-fallback-timeout",
        default_value = "10",
        env = "TG_TCP_FALLBACK_TIMEOUT"
    )]
    pub tcp_fallback_timeout: u64,

    /// Таймаут подключения в секундах для вышестоящих прокси MTProto.
    #[arg(
        long = "upstream-connect-timeout",
        default_value = "5",
        env = "TG_UPSTREAM_CONNECT_TIMEOUT"
    )]
    pub upstream_connect_timeout: u64,

    /// Секунды на отключение от восходящего прокси-сервера MTProto после сбоя.
    #[arg(
        long = "upstream-fail-cooldown",
        default_value = "60",
        env = "TG_UPSTREAM_FAIL_COOLDOWN"
    )]
    pub upstream_fail_cooldown: u64,

    /// Таймаут подключения в секундах для пути к прокси-серверу Cloudflare.
    #[arg(
        long = "cf-connect-timeout",
        default_value = "10",
        env = "TG_CF_CONNECT_TIMEOUT"
    )]
    pub cf_connect_timeout: u64,

    /// Несколько секунд, чтобы отказаться от пути к прокси-серверу Cloudflare после сбоя.
    #[arg(
        long = "cf-fail-cooldown",
        default_value = "60",
        env = "TG_CF_FAIL_COOLDOWN"
    )]
    pub cf_fail_cooldown: u64,

    /// Домен всегда будет представляться как TLS SNI для прямых подключений WebSocket к IP-адресу
    /// DC. Настоящий IP-адрес DC и `Host` по-прежнему используются — только SNI заменяется на этот
    /// несвязанный, предположительно разблокированный домен, например `sprinthost.ru` (значение,
    /// которое использует восходящий tg-ws-proxy).
    ///
    /// Если установлено, фронтирование является безусловным: самый первый ClientHello уже содержит
    /// фронтированный SNI. Реактивный переключатель «передний только после тайм-аута прямого SNI»
    /// сначала пропускает настоящий `telegram.org` SNI, сети, которые RST он видит, никогда не
    /// пропускают (# 111).
    ///
    /// **Вступает в силу только тогда, когда `--dc-ip` настроен для этого DC** — по замыслу, точное
    /// соответствие восходящему tg-ws-proxy: фронтинг применяется только к прямому соединению с
    /// реальным IP-адресом DC Telegram, но никогда к путям CF proxy/Worker/upstream-proxy. Если вы
    /// полагаетесь исключительно на `--cf-domain`/`--default-domains` (без `--dc-ip`), этот флаг не
    /// имеет никакого эффекта.
    ///
    /// Отключено, если не установлено. Проверка сертификата TLS безоговорочно пропускается на
    /// фронтальных соединениях: настоящий сертификат Telegram никогда не может совпадать с
    /// фронтальным сертификатом SNI, поэтому проверка имени хоста всегда будет неудачной — это
    /// присуще методу, а не ошибке.
    #[arg(long = "fronting-domain", env = "TG_FRONTING_DOMAIN")]
    pub fronting_domain: Option<String>,

    /// Наследие: липкое окно, которое продолжало оставаться активным после успеха.
    ///
    /// Фронтирование теперь является безусловным, пока установлен `--fronting-domain`, поэтому нет
    /// окна для изменения размера. Сохраняется доступным для анализа — и скрытым — только для уже
    /// развернутых конфигураций (опции LuCI UCI, системные модули с `TG_FRONTING_COOLDOWN`);
    /// значение игнорируется.
    #[arg(
        long = "fronting-cooldown",
        default_value = "1800",
        env = "TG_FRONTING_COOLDOWN",
        hide = true
    )]
    pub fronting_cooldown: u64,

    /// Наследие: время восстановления после неудачной попытки фронтального удара.
    ///
    /// Фронтирование теперь является безусловным, пока установлен `--fronting-domain`, поэтому
    /// неудачное фронтальное соединение — это просто неудачная попытка прямого WS, как и любая
    /// другая. Сохраняется доступным для анализа и скрытым только для уже развернутых конфигураций;
    /// значение игнорируется.
    #[arg(
        long = "fronting-fail-cooldown",
        default_value = "60",
        env = "TG_FRONTING_FAIL_COOLDOWN",
        hide = true
    )]
    pub fronting_fail_cooldown: u64,

    /// Максимальный возраст пулового соединения WebSocket в секундах. Соединения старше этого
    /// времени отбрасываются и устанавливаются заново.
    #[arg(long = "pool-max-age", default_value = "55", env = "TG_POOL_MAX_AGE")]
    pub pool_max_age: u64,

    /// Обновляйте сегменты теплого пула по таймеру, сразу после того, как их соединения достигают
    /// `--pool-max-age`, чтобы первый клиент после периода простоя все еще находил готовое
    /// соединение.
    ///
    /// По умолчанию отключено, поскольку добавляется фоновый трафик: каждый теплый сегмент
    /// `--pool-size` открывает новый WebSockets примерно один раз для каждого `--pool-max-age`,
    /// даже если никто не использует прокси. Без него пул по-прежнему заполняется при запуске и
    /// повторно заполняется после того, как клиент устанавливает соединение. Не имеет никакого
    /// эффекта с `--pool-size 0`.
    #[arg(long = "pool-auto-renew", env = "TG_POOL_AUTO_RENEW")]
    pub pool_auto_renew: bool,

    /// Проверьте настроенные прокси-домены Cloudflare и восходящие прокси-серверы MTProto на
    /// пригодность, а затем выйдите.
    ///
    /// Для каждого домена CF предпринимается попытка подключения WebSocket через `kws2.{domain}`
    /// (DC 2, без носителя); результат печатается как OK/FAIL с задержкой туда и обратно.
    ///
    /// Для каждого прокси-сервера MTProto устанавливается соединение TCP и отправляется
    /// подтверждение обфускации MTProto. Прокси-серверам FakeTLS (0xee) также предлагается
    /// завершить рукопожатие TLS, чтобы проверка подтвердила сквозное согласование протокола.
    ///
    /// Выход с кодом состояния 0, если все настроенные элементы пройдены, в противном случае — 1.
    #[arg(long = "check", env = "TG_CHECK")]
    pub check: bool,

    /// Также проверьте собственный прослушиватель этого прокси, от начала до конца.
    ///
    /// Процесс связывается и работает как обычно, затем проверяет сокет, который он только что
    /// связал, с помощью запутанного рукопожатия на стороне клиента и настоящего `req_pq_multi`, и
    /// требует расшифровки ответа в `resPQ` Telegram. Это единственный зонд, который охватывает всю
    /// цепочку — входящее рукопожатие, восходящий уровень, выбор маршрутизации и сам контроллер
    /// домена — и поскольку зонд обращается к собственному сокету этого процесса, секрет, адрес и
    /// входящий режим по своей конструкции соответствуют работающей конфигурации.
    ///
    /// Подразумевает `--check` и останавливает процесс с помощью кода завершения проверки. Он
    /// охватывает прослушиватель и маршрутизацию, а не ссылку `tg://`: зонд достигает связанного
    /// сокета через петлю, поэтому неправильный порт `--link-ip` или заблокированный порт LAN все
    /// равно проходит.
    ///
    /// Прослушиватель, настроенный с помощью `--listen-faketls-domain`, сообщается как пропущенный,
    /// а не неисправный: его первый байт представляет собой запись TLS, поэтому простой зонд не
    /// может с ним связаться. Выполнение, единственная проверка которого была пропущена,
    /// завершается ненулевым результатом, поскольку ничего не было проверено.
    #[arg(long = "check-listener", env = "TG_CHECK_LISTENER")]
    pub check_listener: bool,

    /// Распечатайте ссылки подключения каждого включенного прослушивателя и выйдите, ничего не
    /// привязывая: по одной строке `inbound<TAB>label<TAB>url` каждая, чтобы пользовательский
    /// интерфейс, такой как LuCI, предлагал их для копирования.
    #[arg(long = "print-links", env = "TG_PRINT_LINKS")]
    pub print_links: bool,

    /// Используйте список доменов прокси-сервера Cloudflare по умолчанию из вышестоящего
    /// репозитория.
    ///
    /// Если этот параметр установлен, прокси-сервер при запуске извлекает запутанный список рабочих
    /// прокси-доменов CF из GitHub, деобфускирует их и использует как записи `--cf-domain`. Это
    /// позволяет пользователям начать работу без необходимости настраивать собственную зону
    /// Облачная вспышка DNS.
    ///
    /// Извлеченные домены добавляются после любых доменов, поставляемых с `--cf-domain`. Если
    /// выборка не удалась, прокси-сервер обслуживает небольшой встроенный список и выполняет
    /// повторную выборку в фоновом режиме в течение часа.
    ///
    /// Источник: https://github.com/Flowseal/tg-ws-proxy/blob/main/.github/cfproxy-domains.txt
    #[arg(long = "default-domains", env = "TG_DEFAULT_DOMAINS")]
    pub default_domains: bool,

    /// Исходящий прокси-сервер, используемый для всех исходящих соединений.
    ///
    /// Поддерживает прокси `http://user:pass@host:port` CONNECT и прокси `socks5://`/`socks5h://`.
    /// Если этот параметр опущен, также учитываются стандартные переменные среды прокси:
    /// `HTTPS_PROXY`, `ALL_PROXY`, затем `HTTP_PROXY` (включая варианты в нижнем регистре).
    #[arg(long = "outbound-proxy", value_name = "URL", env = "TG_OUTBOUND_PROXY")]
    pub outbound_proxy: Option<String>,

    /// Отключите автоматическое обнаружение исходящего прокси-сервера из стандартных переменных
    /// среды. Также полезно с `TG_OUTBOUND_PROXY=direct`.
    #[arg(long = "no-outbound-proxy", env = "TG_NO_OUTBOUND_PROXY")]
    pub no_outbound_proxy: bool,

    /// Хосты, разделенные запятыми, которые должны обходить исходящий прокси-сервер.
    ///
    /// Поддерживает стандартные записи хоста/домена NO_PROXY, дополнительные порты, CIDR, IPv6 в
    /// квадратных скобках и `*`. Пустые записи домена также могут соответствовать субдоменам.
    /// Стандартные переменные `NO_PROXY`/`no_proxy` учитываются, если они опущены.
    #[arg(long = "no-proxy", value_name = "LIST", env = "TG_NO_PROXY")]
    pub no_proxy: Option<String>,

    /// Метка брандмауэра Linux для исходящих сокетов TCP в десятичном формате или шестнадцатеричном
    /// формате с префиксом 0x.
    #[arg(long = "outbound-mark", value_name = "MARK", env = "TG_OUTBOUND_MARK", value_parser = parse_firewall_mark)]
    pub outbound_mark: Option<u32>,

    #[arg(skip)]
    normalized_secrets: OnceLock<Vec<Vec<u8>>>,

    #[arg(skip)]
    normalized_listen_faketls_domain: OnceLock<Option<String>>,
}

/// Разделите строку аргумента в стиле оболочки на токены.
///
/// Понимает одинарные и двойные кавычки, а также экранирование обратной косой черты вне одинарных
/// кавычек. Используется разработчиком Android (и всем остальным, что имеет текстовое поле, а не
/// реальный аргумент), поэтому те же флаги, которые принимает двоичный файл, можно ввести как одну
/// строку.
pub fn split_cli_args(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                started = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if started {
                    args.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            '\\' if !in_single => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    started = true;
                } else {
                    return Err("trailing backslash in argument list".into());
                }
            }
            other => {
                cur.push(other);
                started = true;
            }
        }
    }

    if in_single || in_double {
        return Err("unclosed quote in argument list".into());
    }
    if started {
        args.push(cur);
    }
    Ok(args)
}

fn parse_firewall_mark(value: &str) -> Result<u32, String> {
    let (digits, radix) = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => (hex, 16),
        None => (value, 10),
    };
    if !digits.starts_with('+')
        && let Ok(mark) = u32::from_str_radix(digits, radix)
    {
        return Ok(mark);
    }
    Err("expected an unsigned 32-bit decimal or 0x-prefixed hexadecimal mark".into())
}

fn parse_transparent_mark(value: &str) -> Result<u32, String> {
    let mark = parse_firewall_mark(value)?;
    if mark.is_power_of_two() {
        return Ok(mark);
    }
    Err("expected a firewall mark with exactly one bit set".into())
}

impl Config {
    pub fn interception_port(&self) -> Option<u16> {
        self.transparent_port
            .or(self.transparent.then_some(self.port))
    }

    /// Разобрать конфигурацию по аргументам CLI.
    pub fn embedded_defaults() -> Self {
        use clap::{CommandFactory, FromArgMatches};
        let matches = Self::command()
            .mut_args(|arg| arg.env(None))
            .get_matches_from(["tg-ws-proxy"]);
        Self::from_arg_matches(&matches).expect("upstream defaults")
    }

    pub fn from_args() -> Self {
        Self::parse().with_defaults()
    }

    /// Анализируйте одну строку командной строки так же, как двоичный анализирует argv.
    ///
    /// Ведущий токен, который не начинается с `-`, рассматривается как имя программы (поэтому
    /// работает `./tg-ws --port 9050`). В противном случае `tg-ws-proxy` добавляется как argv0.
    pub fn try_from_cli_line(line: &str) -> Result<Self, String> {
        let tokens = split_cli_args(line.trim())?;
        let args = match tokens.first() {
            Some(first) if !first.starts_with('-') => tokens,
            _ => {
                let mut args = vec!["tg-ws-proxy".to_string()];
                args.extend(tokens);
                args
            }
        };
        Self::try_parse_from(args)
            .map(Self::with_defaults)
            .map_err(|e| e.render().to_string())
    }

    /// Заполните значения, которые можно использовать по умолчанию только после анализа.
    ///
    /// Выделение из [`Self::from_args`] таким образом, чтобы `Config`, построенный на основе явного
    /// списка аргументов (тестов или чего-либо, встраивающего библиотеку), проходил точно такую
    ///   же нормализацию, что и двоичный файл.
    pub fn with_defaults(mut self) -> Self {
        // `--check-listener` обещает «проверить и выйти», поэтому он подразумевает проверку, а не
        // игнорирование, когда `--check` отсутствует — флаг доступен из `config.conf` и
        // контейнерной среды, где молчание без операции неотличимо от проходящей проверки.
        if self.check_listener {
            self.check = true;
        }

        // Один раз нормализуйте рабочие домены, чтобы путь маршрутизации мог читать их как простой
        // фрагмент. Записи, которые ни к чему не приводят (пустые значения, голая схема), скорее
        // отбрасываются, чем отклоняются — случайная запятая в списке не стоит того, чтобы
        // отказываться начинать заново.
        self.cf_worker_domains = std::mem::take(&mut self.cf_worker_domains)
            .iter()
            .filter_map(|domain| Self::normalize_cf_worker_domain(domain))
            .collect();

        // Введите случайный секрет, если он не был предоставлен.
        if self.secrets.is_empty() {
            let bytes: [u8; 16] = rand::random();
            self.secrets.push(hex::encode(bytes));
        }
        let normalized_secrets: Vec<Vec<u8>> = self
            .secrets
            .iter()
            .map(|secret| decode_secret_key(secret))
            .collect();
        let normalized_listen_faketls_domain = self.derive_listen_faketls_domain();
        self.normalized_secrets = OnceLock::from(normalized_secrets);
        self.normalized_listen_faketls_domain = OnceLock::from(normalized_listen_faketls_domain);

        // Если --dc-ip не   указан, используйте встроенные значения по умолчанию — если только не
        // настроен домен CF или не был запрошен --default-domains (в этом случае прокси-сервер CF
        // становится основным путем для всех контроллеров домена без явных IP-адресов, а список
        // dc_ip по умолчанию будет вводить в заблуждение).
        if self.dc_ip.is_empty() && self.cf_domains.is_empty() && !self.default_domains {
            self.dc_ip = DEFAULT_DC_IP_TARGETS
                .iter()
                .map(|(dc, ip)| (*dc, ip.to_string()))
                .collect();
        }

        // Устаревший --cf-priority здесь расширен, поэтому путь маршрутизации всегда видит только
        // вывод. В расширение попадают только действительно настроенные уровни — устаревший флаг
        // всегда был неактивным для отсутствующего уровня, и его закрепление вместо этого приводило
        // к отказу в запуске. Каждый класс имеет свой собственный явный PIN-код; cf_priority
        // никогда не отменяет его.
        if self.cf_priority {
            let mut legacy = Vec::new();
            if !self.cf_worker_domains.is_empty() {
                legacy.push(UpstreamTier::Cfworker);
            }
            // --default-domains по-прежнему может предоставить список после его выборки, поэтому
            // уровень прокси-сервера сохраняется только на этом обещании и пропускается во время
            // выполнения, если выборка возвращается пустой.
            if !self.cf_domains.is_empty() || self.default_domains {
                legacy.push(UpstreamTier::Cfproxy);
            }
            legacy.push(UpstreamTier::Ws);
            if !self.mtproto_proxies.is_empty() {
                legacy.push(UpstreamTier::Mtproto);
            }
            legacy.push(UpstreamTier::Tcp);

            if self.pinned_upstreams.is_empty() {
                self.pinned_upstreams = legacy.clone();
            }
            if self.pinned_media_upstreams.is_empty() {
                self.pinned_media_upstreams = legacy;
            }
        }

        self
    }

    /// Основной секрет прокси (первое настроенное значение).
    pub fn primary_secret(&self) -> &str {
        self.secrets.first().map(String::as_str).unwrap_or("")
    }

    /// Секрет прокси в виде необработанных байтов (декодированный из шестнадцатеричного кода).
    pub fn secret_bytes(&self) -> Vec<u8> {
        self.normalized_secrets()
            .first()
            .cloned()
            .unwrap_or_default()
    }

    /// Все настроенные секреты прокси в виде необработанных байтов.
    pub fn secret_bytes_list(&self) -> Vec<Vec<u8>> {
        self.normalized_secrets().to_vec()
    }

    /// Все настроенные секреты прокси в представлении времени существования процесса.
    pub fn normalized_secrets(&self) -> &[Vec<u8>] {
        self.normalized_secrets
            .get_or_init(|| {
                self.secrets
                    .iter()
                    .map(|secret| decode_secret_key(secret))
                    .collect()
            })
            .as_slice()
    }

    /// Входящий домен FakeTLS либо из `--listen-faketls-domain`, либо из секрета
    /// `ee<key><domainhex>`.
    pub fn listen_faketls_domain(&self) -> Option<String> {
        self.normalized_listen_faketls_domain()
            .map(ToOwned::to_owned)
    }

    /// Заимствуйте нормализованный входящий домен FakeTLS без выделения.
    pub fn normalized_listen_faketls_domain(&self) -> Option<&str> {
        self.normalized_listen_faketls_domain
            .get_or_init(|| self.derive_listen_faketls_domain())
            .as_deref()
    }

    /// Полное секретное значение для сгенерированной ссылки Telegram.
    pub fn link_secret(&self) -> String {
        self.link_secret_for(self.primary_secret())
    }

    /// Полное значение секрета для сгенерированной ссылки Telegram для любого настроенного секрета.
    pub fn link_secret_for(&self, secret: &str) -> String {
        if let Some(domain) = self.listen_faketls_domain() {
            let key = decode_secret_key(secret);
            return format!("ee{}{}", hex::encode(key), hex::encode(domain.as_bytes()));
        }

        if secret.starts_with("dd") || secret.starts_with("ee") {
            secret.to_string()
        } else {
            format!("dd{}", secret)
        }
    }

    fn derive_listen_faketls_domain(&self) -> Option<String> {
        if let Some(domain) = &self.listen_faketls_domain {
            return Some(domain.clone());
        }

        let raw = hex::decode(self.primary_secret()).ok()?;
        let hostname = crypto::faketls_hostname(&raw)?;
        std::str::from_utf8(hostname).ok().map(ToOwned::to_owned)
    }

    /// Карта DC ID → целевой IP из флагов `--dc-ip`.
    pub fn dc_redirects(&self) -> HashMap<u32, String> {
        self.dc_ip.iter().cloned().collect()
    }

    /// Закрепленный пользователем порядок уровней для одного класса трафика, если таковой имеется.
    ///
    /// `None` означает «использовать лестницу приоритетов по умолчанию». Медийные связи — это те,
    /// чье рукопожатие имеет отрицательный индекс DC; все остальное считается немедийным.
    /// Медиа-класс без собственного вывода наследует немедиа-класс — `--pinned-media-upstream`
    /// существует для переопределения, а не для исключения носителя из выходного решения, которое
    /// уже принял оператор.
    pub fn forced_upstreams(&self, is_media: bool) -> Option<&[UpstreamTier]> {
        if is_media && !self.pinned_media_upstreams.is_empty() {
            Some(&self.pinned_media_upstreams)
        } else if !self.pinned_upstreams.is_empty() {
            Some(&self.pinned_upstreams)
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn transparent_default_domains(&self) -> bool {
        self.interception_port().is_some()
            && self.cf_domains.is_empty()
            && self.cf_worker_domains.is_empty()
            && self.mtproto_proxies.is_empty()
            && self.forced_upstreams(false).is_none()
            && self.forced_upstreams(true).is_none()
    }

    /// Отказаться от запуска, если на закрепленном уровне ничего не настроено.
    ///
    /// В классе, закрепленном на ненастроенном уровне, каждое соединение будет разорвано во время
    /// выполнения, что неотличимо от сломанного прокси — лучше потерпеть неудачу, пока оператор все
    /// еще наблюдает. `ws` не   подлежит исключению: возможность его использования зависит от цели
    /// `--dc-ip` для каждого контроллера домена, которая вместо этого проверяется для каждого
    /// соединения с помощью строки журнала. `cfproxy` проверяется по списку доменов *после*
    /// извлечения `--default-domains`, поэтому он принадлежит пути запуска сервера, а не во время
    /// анализа.
    pub fn validate_pinned_upstreams(&self) -> Result<(), String> {
        for (flag, tiers) in [
            ("--pinned-upstream", &self.pinned_upstreams),
            ("--pinned-media-upstream", &self.pinned_media_upstreams),
        ] {
            for tier in tiers {
                let unconfigured = match tier {
                    UpstreamTier::Cfworker => self.cf_worker_domains.is_empty(),
                    UpstreamTier::Cfproxy => self.cf_domains.is_empty(),
                    UpstreamTier::Mtproto => self.mtproto_proxies.is_empty(),
                    UpstreamTier::Ws | UpstreamTier::Tcp => false,
                };
                if unconfigured {
                    return Err(format!(
                        "{flag} pins the {tier} tier but nothing configures it \
                         (--cf-worker-domain / --cf-domain / --mtproto-proxy)"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Переопределение `--dc-ip` для одного DC.
    ///
    /// Сканирование (крошечного) списка флагов вместо [`Self::dc_redirects`], поэтому путь
    /// маршрутизации для каждого соединения не создает и не удаляет `HashMap` за один поиск.
    ///
    /// Сканируется в обратном порядке, поэтому DC, указанный дважды, разрешается до последнего
    /// заданного `--dc-ip`, что соответствует тому, что делает сбор в [`Self::dc_redirects`].
    /// Удаленный работник может использовать этот адрес даже без локального маршрута IPv6.
    pub fn dc_target_ip(&self, dc: u32) -> Option<&str> {
        self.dc_ip
            .iter()
            .rev()
            .find_map(|(id, ip)| (*id == dc).then_some(ip.as_str()))
    }

    /// Домены Cloudflare Worker, нормализованные для использования `Host` и TLS SNI.
    ///
    /// Нормализация происходит один раз в [`Self::with_defaults`], а не здесь: она считывается на
    /// пути маршрутизации каждого соединения, и перестроение списка для каждого вызова помещает
    /// туда выделение для каждого домена.
    pub fn cf_worker_domains(&self) -> &[String] {
        &self.cf_worker_domains
    }

    /// Первый нормализованный домен Cloudflare Worker. Сохранено для совместимости с однодоменными
    /// сайтами вызовов.
    pub fn cf_worker_domain(&self) -> Option<&str> {
        self.cf_worker_domains.first().map(String::as_str)
    }

    /// Домен Cloudflare Worker нормализован для использования `Host` и TLS SNI.
    fn normalize_cf_worker_domain(domain: &str) -> Option<String> {
        let domain = domain.trim();
        if domain.is_empty() {
            return None;
        }

        let domain = domain
            .strip_prefix("https://")
            .or_else(|| domain.strip_prefix("http://"))
            .unwrap_or(domain);
        let domain = domain
            .split_once('/')
            .map(|(host, _)| host)
            .unwrap_or(domain)
            .trim_end_matches('/');

        if domain.is_empty() {
            None
        } else {
            Some(domain.to_string())
        }
    }

    /// Создайте исходящий соединитель из настроек CLI/env.
    pub fn outbound_connector(&self) -> Result<OutboundConnector, String> {
        OutboundConnector::from_config(
            self.outbound_proxy.as_deref(),
            self.no_proxy.as_deref(),
            !self.no_outbound_proxy,
        )?
        .with_firewall_mark(self.outbound_mark)
    }

    /// Адрес, к которому фактически привязывается прослушиватель TCP.
    ///
    /// Порядок разрешения:
    /// 1. `--host`, если задан явно — выбор пользователя всегда учитывается.
    /// 2. `0.0.0.0` (все интерфейсы), когда `--host` не   указан и IP-адрес LAN
    /// может быть обнаружен автоматически, поэтому адрес, объявленный `link_host` ниже,
    /// действительно достижим, а не только привязывается по шлейфу.
    /// 3. `127.0.0.1` как последний запасной вариант (соединение LAN не   обнаружено).
    pub fn bind_host(&self) -> String {
        if let Some(ref host) = self.host {
            return host.clone();
        }

        if detect_lan_ip().is_some() {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    }

    /// Имя хоста/IP-адрес для рекламы в сгенерированной ссылке `tg://proxy`.
    ///
    /// Порядок разрешения:
    /// 1. `--link-ip`, если задано явно.
    /// 2. Автоматически определяется первый IPv4-адрес без обратной связи при привязке
    /// адрес (см. `bind_host`) является подстановочным знаком (`0.0.0.0`) или шлейфом
    /// (`127.0.0.1`/`::1`).
    /// 3. Дословный адрес привязки в качестве окончательного резервного варианта.
    pub fn link_host(&self) -> String {
        if let Some(ref ip) = self.link_ip {
            return ip.clone();
        }

        let bind_host = self.bind_host();

        // Автоматическое обнаружение, когда адрес привязки недоступен напрямую удаленным клиентам
        // (подстановочный знак или петля). CLI принимает как простые, так и заключенные в скобки
        // адреса прослушивателя IPv6.
        if matches!(bind_host.as_str(), "::" | "[::]") {
            return detect_lan_ip().unwrap_or_else(|| "::1".to_string());
        }
        let bind_is_local = matches!(bind_host.as_str(), "0.0.0.0" | "127.0.0.1" | "::1");
        if bind_is_local && let Some(lan_ip) = detect_lan_ip() {
            return lan_ip;
        }

        bind_host
    }

    /// Размер буфера сокета в байтах.
    #[allow(dead_code)]
    pub fn buf_bytes(&self) -> usize {
        self.buf_kb * 1024
    }
}

/// Декодируйте шестнадцатеричный секрет и удалите его необязательный префикс режима `dd`/`ee`,
/// оставив необработанный ключ, используемый для получения ключа MTProto.
fn decode_secret_key(secret: &str) -> Vec<u8> {
    let raw = hex::decode(secret).expect("secret must be valid hex");

    crypto::secret_key(&raw).to_vec()
}

// ─── LAN Автоопределение IP ──────────────────────────────────────────────────

/// Возвращает первый адрес IPv4 без обратной связи и без локального соединения, найденный на
/// сетевых интерфейсах системы. Используется для создания полезной прокси-ссылки `tg://`, когда
/// прокси привязан к подстановочному знаку или адресу обратной связи.
///
/// Работает путем открытия сокета UDP и «подключения» его к общедоступному IP-адресу (пакеты
/// фактически не отправляются); таблица маршрутизации ОС затем заполняет адрес локального
/// источника.
fn detect_lan_ip() -> Option<String> {
    // 8.8.8.8:80 — это общедоступный DNS Google. На самом деле никакой пакет не отправляется — нам
    // просто нужен любой известный маршрутизируемый адрес, чтобы ядро   могло выбрать для нас
    // правильный исходный интерфейс через таблицу маршрутизации.
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;

    let local_addr = socket.local_addr().ok()?;
    let ip = local_addr.ip();

    // Возвращайте только пригодный для использования одноадресный IPv4-адрес.
    if let std::net::IpAddr::V4(v4) = ip
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_unspecified()
    {
        return Some(v4.to_string());
    }

    None
}
