use super::{
    Config, Request, Response, json_response, local_proxy_connection,
    read_regular_file_with_metadata, route_request, same_origin, static_asset, text_response, warp,
};
use pbkdf2::pbkdf2_hmac_array;
use serde_json::{Map, Value, json};
use sha2::Sha256;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const SETTINGS: &str = "/api/panel/keendns";
const LOGIN: &str = "/api/panel/keendns/login";
const COOKIE: &str = "__Host-r2o-panel";
const MAX_AGE: u64 = 8 * 60 * 60;
const MAX_SESSIONS: usize = 8;
const MAX_BODY: usize = 1024;
const ITERATIONS: u32 = 600_000;

struct Access {
    host: String,
    password: Option<Password>,
}

struct Password {
    salt: [u8; 16],
    digest: [u8; 32],
}

impl Password {
    fn derive(password: &str, salt: &[u8; 16]) -> [u8; 32] {
        pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, ITERATIONS)
    }
}

struct Session {
    token: [u8; 32],
    salt: [u8; 16],
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Sessions {
    active: Vec<Session>,
    next_attempt: Option<Instant>,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sessions").finish_non_exhaustive()
    }
}

impl Access {
    fn path(config: &Config) -> PathBuf {
        config.manager_root.join("state/panel-keendns.json")
    }

    fn load(config: &Config) -> io::Result<Option<Self>> {
        let (bytes, metadata) = match read_regular_file_with_metadata(&Self::path(config), 4096) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no arguments or preconditions.
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::other("небезопасные права файла доступа KeenDNS"));
            }
        }
        #[cfg(not(unix))]
        let _ = metadata;
        let value: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let invalid = || io::Error::other("некорректные настройки KeenDNS");
        let host = value["host"]
            .as_str()
            .filter(|host| valid_host(host))
            .ok_or_else(invalid)?;
        let password = match value.get("password") {
            Some(Value::Null) => None,
            Some(record) => Some(Password {
                salt: read_byte_array(&record["salt"]).ok_or_else(invalid)?,
                digest: read_byte_array(&record["digest"]).ok_or_else(invalid)?,
            }),
            None => return Err(invalid()),
        };
        Ok(Some(Self {
            host: host.to_owned(),
            password,
        }))
    }

    fn save(&self, config: &Config) -> io::Result<()> {
        let path = Self::path(config);
        let dir = path.parent().expect("каталог состояния панели");
        let temp = dir.join(format!(
            ".panel-keendns.{}.tmp",
            hex::encode(random::<16>()?)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        let result = (|| {
            let password = self.password.as_ref().map(|password| {
                json!({
                    "salt": password.salt.as_slice(),
                    "digest": password.digest.as_slice(),
                })
            });
            serde_json::to_writer(&mut file, &json!({"host": self.host, "password": password}))?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &path)?;
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn read_byte_array<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let values = value.as_array()?;
    if values.len() != N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, value) in bytes.iter_mut().zip(values) {
        *byte = u8::try_from(value.as_u64()?).ok()?;
    }
    Some(bytes)
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    if !r2o_core::random::fill_exact(&mut bytes) {
        return Err(io::Error::other("источник случайных чисел недоступен"));
    }
    Ok(bytes)
}

fn valid_host(host: &str) -> bool {
    r2o_core::telegram_cf::valid_proxy_domain(host)
}

fn private(response: Response) -> Response {
    let mut response = response;
    response
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("Cache-Control"));
    response.header("Cache-Control", "no-store")
}

fn error(status: u16, message: &str) -> Response {
    private(json_response(status, &json!({"message":message})))
}

pub(super) fn route(
    config: &Config,
    mut request: Request<'_>,
    stream: Option<&TcpStream>,
) -> Response {
    if let Some(response) = restrict(config, &mut request, stream) {
        return response;
    }
    let proxied = request.keendns_proxy;
    let response = route_request(config, request, stream);
    if proxied { private(response) } else { response }
}

fn restrict(
    config: &Config,
    request: &mut Request<'_>,
    stream: Option<&TcpStream>,
) -> Option<Response> {
    if request.path == SETTINGS {
        return Some(settings(config, request, stream));
    }
    if !config.keenetic {
        return None;
    }
    let host = request.unique_header("Host");
    if host.is_none() && request.header("Host").is_some() {
        return Some(error(400, "Дублированный Host"));
    }
    let local_proxy = stream.is_some_and(local_proxy_connection);
    let dns_host = host
        .and_then(|host| host.split(':').next())
        .filter(|host| valid_host(host));
    let proxy_header = [
        "Forwarded",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Real-IP",
    ]
    .iter()
    .any(|name| request.header(name).is_some());
    let proxied = local_proxy
        && (proxy_header || (dns_host.is_some() && !warp::panel_host(config, request, stream)));
    let access = if proxied || dns_host.is_some() {
        match Access::load(config) {
            Ok(access) => access,
            Err(_) => return Some(error(503, "Настройки доступа KeenDNS недоступны")),
        }
    } else {
        None
    };
    let exact = access.as_ref().is_some_and(|access| {
        host.is_some_and(|host| {
            host.strip_suffix(":443")
                .unwrap_or(host)
                .eq_ignore_ascii_case(&access.host)
        })
    });
    if !exact && !proxied {
        return None;
    }
    let Some(password) = access
        .as_ref()
        .filter(|_| exact && local_proxy)
        .and_then(|access| access.password.as_ref())
    else {
        return Some(error(
            403,
            "Удалённый доступ к панели выключен для этого адреса",
        ));
    };
    request.keendns_proxy = true;
    if request.path == LOGIN {
        return Some(login(config, request, password));
    }
    if authenticated(config, request, password) {
        if request.method != "GET" && !same_origin(request) {
            return Some(error(403, "Управление разрешено только с этой панели"));
        }
        return None;
    }
    Some(match (request.method, request.path) {
        ("GET", "/") => private(static_asset(
            config,
            request,
            "keendns-login.html",
            "text/html; charset=utf-8",
        )),
        ("GET", "/assets/keendns-login.js") => private(static_asset(
            config,
            request,
            "keendns-login.js",
            "application/javascript; charset=utf-8",
        )),
        ("GET", "/assets/panel.css") => private(static_asset(
            config,
            request,
            "panel.css",
            "text/css; charset=utf-8",
        )),
        _ => error(401, "Войдите в панель"),
    })
}

fn settings(config: &Config, request: &Request<'_>, stream: Option<&TcpStream>) -> Response {
    if !config.keenetic {
        return text_response(404, "not found\n");
    }
    if !config.control_enabled
        || stream.is_some_and(local_proxy_connection)
        || !warp::panel_host(config, request, stream)
    {
        return error(
            403,
            "Откройте настройки удалённого доступа по LAN-адресу панели",
        );
    }
    let access = match Access::load(config) {
        Ok(access) => access,
        Err(_) => return error(503, "Настройки доступа KeenDNS недоступны"),
    };
    if request.method == "GET" {
        return settings_response(access.as_ref());
    }
    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !same_origin(request) {
        return error(403, "Настройки доступны только из этой панели");
    }
    let Some(input) = json_input(request) else {
        return error(400, "Некорректные настройки удалённого доступа");
    };
    let mut sessions = config.remote_sessions.lock().expect("сеансы KeenDNS");
    let next = match (
        input.len(),
        input.get("host"),
        input.get("password"),
        input.get("disable"),
    ) {
        (2, Some(Value::String(host)), Some(Value::String(password)), None) => {
            let host = host.trim().to_ascii_lowercase();
            if !valid_host(&host) || !valid_password(password) {
                return error(
                    400,
                    "Укажите домен KeenDNS и пароль от 12 символов (до 128 байт)",
                );
            }
            let Ok(salt) = random() else {
                return error(500, "Не удалось подготовить пароль");
            };
            Access {
                host,
                password: Some(Password {
                    salt,
                    digest: Password::derive(password, &salt),
                }),
            }
        }
        (1, None, None, Some(Value::Bool(true))) => {
            let Some(access) = access else {
                return settings_response(None);
            };
            Access {
                password: None,
                ..access
            }
        }
        _ => return error(400, "Некорректное действие"),
    };
    if next.save(config).is_err() {
        return error(500, "Не удалось сохранить настройки KeenDNS");
    }
    *sessions = Sessions::default();
    settings_response(Some(&next))
}

fn settings_response(access: Option<&Access>) -> Response {
    private(json_response(
        200,
        &json!({
            "enabled": access.is_some_and(|access| access.password.is_some()),
            "host": access.map(|access| access.host.as_str()),
        }),
    ))
}

fn json_input(request: &Request<'_>) -> Option<Map<String, Value>> {
    if request.body.len() > MAX_BODY
        || request.query_present
        || !request
            .unique_header("Content-Type")
            .is_some_and(|value| value.split(';').next() == Some("application/json"))
    {
        return None;
    }
    match serde_json::from_slice(request.body).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

fn valid_password(password: &str) -> bool {
    password.len() <= 128
        && password.chars().count() >= 12
        && !password.chars().any(char::is_control)
}

fn login(config: &Config, request: &Request<'_>, password: &Password) -> Response {
    if request.method != "POST" {
        return text_response(405, "method not allowed\n");
    }
    if !same_origin(request) {
        return error(403, "Откройте панель по её HTTPS-адресу KeenDNS");
    }
    let Some(input) = json_input(request) else {
        return error(400, "Некорректный запрос входа");
    };
    let Some(candidate) = input
        .get("password")
        .and_then(Value::as_str)
        .filter(|_| input.len() == 1)
    else {
        return error(400, "Некорректный запрос входа");
    };
    let now = Instant::now();
    let mut sessions = config.remote_sessions.lock().expect("сеансы KeenDNS");
    if sessions.next_attempt.is_some_and(|next| now < next) {
        return error(429, "Повторите попытку через несколько секунд").header("Retry-After", "3");
    }
    sessions.next_attempt = Some(now + Duration::from_secs(3));
    drop(sessions);
    if !valid_password(candidate)
        || !bool::from(Password::derive(candidate, &password.salt).ct_eq(&password.digest))
    {
        return error(401, "Неверный пароль");
    }
    let Ok(token) = random() else {
        return error(500, "Не удалось создать сеанс");
    };
    let mut sessions = config.remote_sessions.lock().expect("сеансы KeenDNS");
    sessions
        .active
        .retain(|session| session.expires > now && session.salt == password.salt);
    if sessions.active.len() == MAX_SESSIONS {
        sessions.active.remove(0);
    }
    sessions.active.push(Session {
        token,
        salt: password.salt,
        expires: now + Duration::from_secs(MAX_AGE),
    });
    private(json_response(200, &json!({"ok":true}))).header(
        "Set-Cookie",
        format!(
            "{COOKIE}={}; Path=/; Max-Age={MAX_AGE}; Secure; HttpOnly; SameSite=Strict",
            hex::encode(token)
        ),
    )
}

fn authenticated(config: &Config, request: &Request<'_>, password: &Password) -> bool {
    let Some(value) = request.unique_header("Cookie").and_then(|cookies| {
        cookies
            .split(';')
            .filter_map(|cookie| cookie.trim().split_once('='))
            .find_map(|(name, value)| (name == COOKIE).then_some(value))
    }) else {
        return false;
    };
    let mut token = [0; 32];
    if hex::decode_to_slice(value, &mut token).is_err() {
        return false;
    }
    let now = Instant::now();
    config
        .remote_sessions
        .lock()
        .expect("сеансы KeenDNS")
        .active
        .iter()
        .any(|session| {
            session.expires > now
                && session.salt == password.salt
                && session.token.ct_eq(&token).into()
        })
}

#[test]
fn password_digest_is_compatible_with_pbkdf2_sha256() {
    let digest = Password::derive("keendns-test-password", b"0123456789abcdef");
    assert_eq!(
        hex::encode(digest),
        "7ccc5772ebc4aae2642f4de7ec6655e6fa9909bbef151a9bfefc5a4ff94d8090"
    );
}
