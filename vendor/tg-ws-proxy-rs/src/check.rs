//! Проверка подключения для прокси-доменов Cloudflare, восходящих прокси-серверов MTProto и
//! собственного прослушивателя прокси.
//!
//! Запустите `--check`, чтобы проверить маршруты до того, как прокси-сервер будет обслуживать
//! клиентов: он завершает работу со статусом 0, когда каждая проверка проходит, или со статусом 1,
//! когда какая-либо из них не удалась. При использовании `--check-listener` процесс привязывается и
//! работает как обычно, проверяет сокет, который он только что связал, а затем останавливается с
//! кодом завершения проверки — так что секрет, адрес и входящий режим прослушивателя — это те,
//! которые он фактически обслуживает, а не копии, которые пользователю приходится повторять.
//!
//! ## Что тестируется
//!
//! **Домен CF** — попытка подключения WebSocket осуществляется через `kws2.{domain}:443`. Успешное
//! обновление HTTP 101 (статус `Connected`) означает, что Cloudflare правильно маршрутизирует
//! трафик WebSocket на сервер Telegram DC 2, и домен можно использовать прокси.
//!
//! **CF Worker** — туннель WebSocket Worker к DC 2 открывается *и* через него проталкивается
//! 64-байтовая инициализация MTProto. Обновление само по себе ничего не говорит: Worker возвращает
//! `101` до того, как его TCP `connect()` в Telegram, как известно, сработало, поэтому только
//! инициализация — и тишина, которая должна последовать за ней — доказывает, что дальний конец
//! действительно является DC.
//!
//! **Прокси-сервер MTProto (обычный / 0xdd)** — устанавливается соединение TCP и отправляется
//! 64-байтовое подтверждение обфускации MTProto. Успешная отправка подтверждает, что прокси-сервер
//! доступен на сетевом уровне.
//!
//! **Прокси-сервер MTProto (FakeTLS / 0xee)** — То же, что и выше, но сначала отправляется
//! правильный TLS ClientHello с аутентификацией HMAC. Зонд ожидает ложного ответа на рукопожатие
//! TLS от сервера; успешный слив подтверждает как достижимость, так и правильную поддержку
//! протокола.
//!
//! **Собственный прослушиватель** (`--check-listener`) — зонд обращается к сокету, который только
//! что связал этот процесс, так, как это делает клиент: 64-байтовое запутанное рукопожатие, затем
//! настоящий `req_pq_multi`, и ответ должен расшифровываться в `resPQ` Telegram. Рукопожатие,
//! которое просто принимает слушатель, не является здесь вердиктом по той же причине, по которой
//! зонд Worker отправляет init: слушатель принимает эти 64 байта до того, как ему будет куда их
//! переслать, поэтому только ответ DC говорит, что цепочка — входящее рукопожатие, выбранный
//! уровень, DC — работает.
//!
//! Он охватывает прослушиватель и маршрутизацию, а не ссылку `tg://`: зонд достигает связанного
//! сокета через петлю, поэтому неправильное `--link-ip`, отсутствующее перенаправление порта или
//! правило брандмауэра LAN все равно проходит.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cipher::StreamCipher;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{Config, MtProtoProxy, default_dc_ip};
use crate::crypto::{self, AesCtr256, ProtoTag, generate_client_handshake};
use crate::faketls;
use crate::outbound::OutboundConnector;
use crate::ws_client::{
    CfDialOpts, connect_cf_worker_ws_for_dc_with_outbound_opts,
    connect_cf_ws_for_dc_with_outbound_ordered, ws_recv, ws_send,
};

// ──Результат зонда ────────────────────────────────────────────────────────────

enum ProbeStatus {
    Ok(Duration),
    Fail(String),
}

impl ProbeStatus {
    fn marker(&self) -> &'static str {
        match self {
            Self::Ok(_) => "OK ",
            Self::Fail(_) => "FAIL",
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Ok(d) => format!("{}ms", d.as_millis()),
            Self::Fail(reason) => reason.clone(),
        }
    }

    fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }

    fn print_result(&self, label: &str) {
        // Установщики маршрутизатора анализируют одну строку для каждой конечной точки. Журналы
        // зондирования могут появляться на стандартном выводе во время повторной попытки, поэтому
        // записывайте всю строку вместе.
        println!("  {label:40}  ... [{}]  {}", self.marker(), self.detail());
    }
}

// ─── Запрос зонда прослушивателя ─────────────────────────────────────────────────

/// Конструктор Telegram `resPQ`: ответ на `req_pq_multi` и единственное доказательство того, что
/// дальний конец туннеля — это центр обработки данных, а не промежуточный блок, который принимает
/// рукопожатие.
const RES_PQ_CTOR: u32 = 0x0516_2463;

/// Смещение байта конструктора в простом кадре MTProto: 4 байта длины кадра, 8 для `auth_key_id`, 8
/// для идентификатора сообщения, 4 для длины тела.
const FRAME_CTOR_OFFSET: usize = 24;

/// Заголовок простого кадра MTProto — достаточно байтов для чтения конструктора.
const FRAME_HEADER_LEN: usize = FRAME_CTOR_OFFSET + 4;

/// Адрес для проверки прослушивателя, привязанного к `bound`.
///
/// Подстановочный знак не является пунктом назначения: `0.0.0.0` становится шлейфом IPv4, а `[::]`
/// становится шлейфом IPv6, а не `127.0.0.1`, поскольку сокет v6 с установленным V6ONLY (по
/// умолчанию в Windows и Linux с `bindv6only=1`) недоступен через IPv4. Все остальное уже является
/// адресом, который клиент может набрать.
fn probe_addr(bound: SocketAddr) -> SocketAddr {
    if !bound.ip().is_unspecified() {
        return bound;
    }
    match bound {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port()),
        SocketAddr::V6(v6) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port()),
    }
}

/// Размер запроса `req_pq_multi`: длина 4 байта, пакет размером 40 байт, который он охватывает, и
/// без заполнения — размер пакета уже кратен 4.
const REQ_PQ_MULTI_LEN: usize = 44;

/// Запрос `req_pq_multi` в дополненном промежуточном транспорте.
///
/// Вот что клиент отправляет после завершения рукопожатия обфускации: 8 нулевых байтов, в которых
/// установленный сеанс будет содержать `auth_key_id`, затем идентификатор сообщения, длину тела и
/// тело — с префиксом длины и дополненное до кратного 4 — форму, которую сплиттер считывает с
/// провода. Каждое поле имеет фиксированную ширину, а заполнение всегда равно нулю, поэтому кадр
/// заполняется на месте, а не создается из буферов.
///
/// Идентификатор сообщения представляет собой время Unix с фиксированной точкой, с двумя младшими
/// битами пустыми и исходит от локальных часов: маршрутизатор, RTC которого еще не установлен,
/// может быть отклонен здесь, в то время как его клиенты, которые используют свои собственные часы,
/// не могут.
pub(crate) fn build_req_pq_multi() -> [u8; REQ_PQ_MULTI_LEN] {
    const REQ_PQ_MULTI_CTOR: u32 = 0xbe7e_8ef1;
    const BODY_LEN: usize = 4 + 16;

    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let fraction = (u64::from(time.subsec_nanos()) << 32) / 1_000_000_000;
    let msg_id = (time.as_secs() << 32) | (fraction & !3).max(4);

    let mut frame = [0u8; REQ_PQ_MULTI_LEN];
    // Префикс длины охватывает пакет: 8 + 8 + 4 + тело, уже кратное 4, поэтому кадр не содержит
    // собственного заполнения.
    frame[..4].copy_from_slice(&((REQ_PQ_MULTI_LEN - 4) as u32).to_le_bytes());
    // Байты 4..12 остаются нулевыми: сеанса еще нет, поэтому `auth_key_id` равен 0.
    frame[12..20].copy_from_slice(&msg_id.to_le_bytes());
    frame[20..24].copy_from_slice(&(BODY_LEN as u32).to_le_bytes());
    frame[24..28].copy_from_slice(&REQ_PQ_MULTI_CTOR.to_le_bytes());
    rand::rng().fill_bytes(&mut frame[28..44]);
    frame
}

/// Истинно, если расшифрованный ответ — это `resPQ` Telegram.
fn reply_is_res_pq(plain: &[u8]) -> bool {
    let Some(header) = plain.get(..FRAME_HEADER_LEN) else {
        return false;
    };

    let mut auth_key_id = [0u8; 8];
    auth_key_id.copy_from_slice(&header[4..12]);
    let mut ctor = [0u8; 4];
    ctor.copy_from_slice(&header[FRAME_CTOR_OFFSET..FRAME_HEADER_LEN]);

    u64::from_le_bytes(auth_key_id) == 0 && u32::from_le_bytes(ctor) == RES_PQ_CTOR
}

#[cfg(target_os = "linux")]
pub(crate) fn matches_res_pq(request: &[u8; REQ_PQ_MULTI_LEN], reply: &[u8]) -> bool {
    let Some(header) = reply.get(..44) else {
        return false;
    };
    let frame_len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let body_len = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
    reply_is_res_pq(header)
        && frame_len == reply.len() - 4
        && (36..=reply.len() - 24).contains(&body_len)
        && header[28..44] == request[28..44]
}

// ── Отдельные зонды ──────────────────────────────────────────────────────

/// Проверьте домен CF, попытавшись установить через него соединение WebSocket с DC 2.
///
/// DC 2 используется в качестве репрезентативного дата-центра — если домен правильно настроен в
/// Cloudflare (запись `kws2.{domain}` A, Orange-cloud, Flexible SSL), этот зонд пройдет успешно, и
/// другие DC тоже должны работать.
async fn probe_cf_domain(
    domain: &str,
    skip_tls: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
    http_fallback: bool,
) -> ProbeStatus {
    let start = Instant::now();
    let (ws, _record, _all_redirects) = connect_cf_ws_for_dc_with_outbound_ordered(
        2,
        &[domain.to_string()],
        false,
        skip_tls,
        timeout,
        outbound,
        0,
        opts,
        http_fallback,
    )
    .await;
    if ws.is_some() {
        ProbeStatus::Ok(start.elapsed())
    } else {
        ProbeStatus::Fail(if opts.cf_ips.is_empty() {
            "WebSocket connection failed — check DNS records and Cloudflare settings".to_string()
        } else {
            "WebSocket connection failed through every --cf-ip — check the preferred IPs and Cloudflare settings".to_string()
        })
    }
}

/// Как долго зонд Worker будет ждать, пока его туннель будет разрушен, прежде чем объявить его
/// исправным.
///
/// Telegram отвечает на 64-байтовую инициализацию молчанием — он говорит только тогда, когда клиент
/// отправляет запрос — поэтому молчание *является* здесь сигналом успеха, и зонду остается только
/// ждать его. Достаточно длинный, чтобы охватить поездку туда и обратно Worker плюс рукопожатие DC,
/// и достаточно короткий, чтобы `--check` оставался интерактивным.
const WORKER_TUNNEL_SETTLE: Duration = Duration::from_secs(3);

/// Проверьте Cloudflare Worker, открыв его туннель WebSocket к DC 2 и пропустив через него
/// настоящую инициализацию MTProto.
///
/// Само по себе обновление WebSocket ничего не доказывает о туннеле: Cloudflare отвечает на `101`
/// из самого сценария Worker до того, как — и независимо от того, будет ли — успешен его
/// `connect()` к Telegram DC. Таким образом, Worker, который не может связаться с Telegram, прошел
/// эту проверку, в то время как все реальные клиенты, прошедшие через него, мгновенно умерли (#93).
/// Отправка инициализации и отслеживание закрытия — вот что отличает их друг от друга.
async fn probe_cf_worker(
    domain: &str,
    skip_tls: bool,
    timeout: Duration,
    outbound: &OutboundConnector,
    opts: CfDialOpts<'_>,
) -> ProbeStatus {
    let Some(dst) = default_dc_ip(2) else {
        return ProbeStatus::Fail("DC 2 default IP is missing".to_string());
    };

    let start = Instant::now();
    let ws = connect_cf_worker_ws_for_dc_with_outbound_opts(
        domain, dst, 2, false, skip_tls, timeout, outbound, opts,
    )
    .await;
    let Some(mut ws) = ws else {
        return ProbeStatus::Fail(if opts.cf_ips.is_empty() {
            "Worker WebSocket tunnel failed — check Worker code and domain".to_string()
        } else {
            "Worker WebSocket tunnel failed through every --cf-ip — check the preferred IPs and Worker code".to_string()
        });
    };

    let relay_init = crypto::generate_relay_init(ProtoTag::Intermediate, 2);
    if let Err(e) = ws_send(&mut ws, relay_init.to_vec()).await {
        return ProbeStatus::Fail(format!("Worker tunnel closed on send: {}", e));
    }

    // Все, что волнует пользователя о сроках, уже произошло; ожидание урегулирования, приведенное
    // ниже, представляет собой фиксированную стоимость зонда, а не задержку туннеля, и сообщение об
    // этом заставит каждого здорового работника выглядеть на три секунды медленнее.
    let elapsed = start.elapsed();

    // Все, что сюда поступает, — это смерть туннеля: либо близкий кадр, либо случайная полезная
    // нагрузка от чего-то на `dst:443`, которое не является Telegram DC.
    match tokio::time::timeout(WORKER_TUNNEL_SETTLE, ws_recv(&mut ws)).await {
        Err(_) => ProbeStatus::Ok(elapsed),
        Ok(None) => ProbeStatus::Fail(format!(
            "Worker tunnel to {} closed immediately — the Worker cannot reach Telegram \
             (check its live logs in the Cloudflare dashboard)",
            dst
        )),
        Ok(Some(data)) => ProbeStatus::Fail(format!(
            "Worker tunnel to {} answered the MTProto init with {} unexpected bytes — \
             the far end is not a Telegram DC",
            dst,
            data.len()
        )),
    }
}

/// Проверьте прокси-сервер MTProto (обычный или FakeTLS), подключившись, отправив подтверждение
/// обфускации MTProto и — по простому пути — запросив обратно настоящий `resPQ`.
///
/// Для прокси-серверов FakeTLS зонд истощает поддельное рукопожатие TLS сервера, проверяя сквозное
/// согласование протокола; чтение `resPQ` через этот уровень записи является следующим шагом. Для
/// простых прокси раньше было достаточно соединения TCP и отправки рукопожатия, которые принимали
/// восходящий поток, который вообще не может связаться с Telegram — та же слабость, которая была у
/// зонда-слушателя, поэтому теперь он разделяет [`require_res_pq`].
async fn probe_mtproto_proxy(
    proxy: &MtProtoProxy,
    timeout: Duration,
    outbound: &OutboundConnector,
) -> ProbeStatus {
    let key_bytes = proxy.secret_key();
    let faketls_hostname = proxy.faketls_hostname();

    let start = Instant::now();

    // ── Подключение TCP ───────────────────────────────────────────────────
    let stream = match outbound.connect(&proxy.host, proxy.port, timeout).await {
        Ok(s) => s,
        Err(e) => return ProbeStatus::Fail(format!("TCP connect failed: {}", e)),
    };
    let _ = stream.set_nodelay(true);

    // Используйте индекс DC 2 (не медиа) в качестве репрезентативной цели тестирования.
    let (handshake, mut enc, mut dec) =
        generate_client_handshake(key_bytes, 2, ProtoTag::PaddedIntermediate);
    let (mut reader, mut writer) = stream.into_split();

    if let Some(hostname) = faketls_hostname {
        // ── FakeTLS путь ────────────────────────────────────────────────
        let mut client_hello = faketls::build_faketls_client_hello(hostname);
        faketls::sign_faketls_client_hello(&mut client_hello, key_bytes);

        if let Err(e) = writer.write_all(&client_hello).await {
            return ProbeStatus::Fail(format!("send FakeTLS ClientHello: {}", e));
        }

        // Сбросьте фальшивое рукопожатие TLS сервера (ServerHello → CCS → AppData).
        let drained =
            tokio::time::timeout(timeout, faketls::drain_faketls_server_hello(&mut reader))
                .await
                .unwrap_or(false);

        if !drained {
            return ProbeStatus::Fail(
                "FakeTLS server handshake failed or timed out — check secret and proxy address"
                    .to_string(),
            );
        }
    } else {
        // ── Путь MTProto Plain ───────────────────────────────────────────
        if let Err(e) = writer.write_all(&handshake).await {
            return ProbeStatus::Fail(format!("send MTProto handshake: {}", e));
        }

        // Принятое рукопожатие только говорит о том, что сокет открыт: прокси-сервер отвечает на
        // него до того, как сработает его собственный маршрут к контроллеру домена, а Telegram за
        // ним хранит молчание. Запросите resPQ, как это делает зонд прослушивателя.
        if let Err(e) = require_res_pq(
            &mut reader,
            &mut writer,
            &mut enc,
            &mut dec,
            timeout,
            "the upstream proxy",
        )
        .await
        {
            return ProbeStatus::Fail(e);
        }
    }

    ProbeStatus::Ok(start.elapsed())
}

/// Отправьте настоящий `req_pq_multi` через запутанный поток и потребуйте расшифровки ответа в
/// `resPQ`.
///
/// Это та часть, которая отделяет «одноранговый узел принял наше рукопожатие» от «одноранговый узел
/// достиг Telegram», и это необходимо обоим зондам: прослушиватель принимает рукопожатие до того,
/// как ему будет куда перенаправить соединение, а восходящий прокси-сервер принимает его до того,
/// как сработает его собственный маршрут к центру обработки данных. Успешная отправка говорит
/// только о том, что сокет открыт — ловушка, в которую попал зонд Worker в #93.
///
/// `peer` называет другой конец в сообщениях об ошибках («прослушиватель», «восходящий прокси»),
/// поэтому каждый вызывающий абонент сохраняет свою собственную формулировку.
async fn require_res_pq<R, W>(
    reader: &mut R,
    writer: &mut W,
    enc: &mut AesCtr256,
    dec: &mut AesCtr256,
    timeout: Duration,
    peer: &str,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut request = build_req_pq_multi();
    enc.apply_keystream(&mut request);
    writer
        .write_all(&request)
        .await
        .map_err(|e| format!("send req_pq_multi: {e}"))?;

    // Читайте до тех пор, пока заголовок фиксированного размера не будет завершен. Telegram хранит
    // молчание до тех пор, пока не получит запрос, а пул прокси-сервера все еще может появиться,
    // поэтому он ожидает весь бюджет, разрешенный вызывающей стороной.
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0;
    let read = tokio::time::timeout(timeout, async {
        while filled < header.len() {
            match reader.read(&mut header[filled..]).await {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })
    .await;

    // Расшифруйте все, что прибыло, чтобы транспортная ошибка, отправленная через тот же поток,
    // была читаема как одна.
    dec.apply_keystream(&mut header[..filled]);

    match read {
        Err(_) => Err(format!("no reply within {}s", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("read from {peer}: {e}")),
        Ok(Ok(())) if filled == 0 => Err(format!(
            "{peer} closed without answering — no tier reached the DC"
        )),
        // Транспортная ошибка приходит как обычный пакет: длина 4 байта равна 4, за которой следует
        // отрицательный код, то есть в сети 8 байт. Голый 4-байтовый префикс не является ошибкой —
        // это усеченный пакет.
        Ok(Ok(())) if filled >= 8 && header[..4] == 4u32.to_le_bytes() => {
            let mut code = [0u8; 4];
            code.copy_from_slice(&header[4..8]);
            Err(format!(
                "{peer} reported a transport error: {}",
                i32::from_le_bytes(code)
            ))
        }
        Ok(Ok(())) if filled < header.len() => Err(format!(
            "{peer} closed after {filled} of {} header bytes — no tier reached the DC",
            header.len()
        )),
        Ok(Ok(())) if reply_is_res_pq(&header) => Ok(()),
        Ok(Ok(())) => Err(format!("{peer}'s reply is not resPQ")),
    }
}

/// Проверьте слушателя на `addr` так, как это сделал бы клиент.
///
/// Подключается, отправляет рукопожатие обфускации и настоящий `req_pq_multi` и требует расшифровки
/// ответа на `resPQ` — см. [`require_res_pq`], чтобы узнать, почему ничего более слабого не
/// подойдет.
///
/// Соединение осуществляется через прямой соединитель: наш собственный прослушиватель никогда не
/// является исходящим, и настроенный `--outbound-proxy` в противном случае перенес бы зонд на петлю
/// этой машины, а не на эту.
async fn probe_listener(
    addr: SocketAddr,
    secret: &[u8],
    dc_idx: i16,
    timeout: Duration,
) -> ProbeStatus {
    let start = Instant::now();
    let direct = OutboundConnector::direct();

    let stream = match direct
        .connect(&addr.ip().to_string(), addr.port(), timeout)
        .await
    {
        Ok(stream) => stream,
        Err(e) => return ProbeStatus::Fail(format!("TCP connect failed: {}", e)),
    };
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();

    let (handshake, mut enc, mut dec) =
        generate_client_handshake(secret, dc_idx, ProtoTag::PaddedIntermediate);
    if let Err(e) = writer.write_all(&handshake).await {
        return ProbeStatus::Fail(format!("send MTProto handshake: {}", e));
    }

    match require_res_pq(
        &mut reader,
        &mut writer,
        &mut enc,
        &mut dec,
        timeout,
        "the listener",
    )
    .await
    {
        Ok(()) => ProbeStatus::Ok(start.elapsed()),
        Err(e) => ProbeStatus::Fail(e),
    }
}

// ─── Метка типа прокси ────────────────────────────────────────────────────────

fn proxy_kind(proxy: &MtProtoProxy) -> &'static str {
    // Проверьте первый байт декодированного шестнадцатеричного секрета.
    let first_byte = proxy
        .secret
        .get(..2)
        .and_then(|s| u8::from_str_radix(s, 16).ok());
    match first_byte {
        Some(0xee) => "FakeTLS",
        Some(0xdd) => "padded",
        _ => "plain",
    }
}

// ─── Основная точка входа ───────────────────────────────────────────────────────

/// Запустите полную проверку подключения для всех настроенных доменов CF и прокси-серверов MTProto.
///
/// Выводит удобочитаемый отчет на стандартный вывод. Возвращает `true` при прохождении каждой
/// проверки, чтобы вызывающая сторона могла выйти с соответствующим кодом состояния.
pub async fn run_check(config: &Config) -> bool {
    let outbound = match config.outbound_connector() {
        Ok(outbound) => outbound,
        Err(e) => {
            eprintln!("Invalid outbound proxy configuration: {e}");
            return false;
        }
    };
    run_check_with_outbound(config, &outbound, None).await
}

/// То же, что и [`run_check`], но использует предварительно созданный исходящий соединитель,
/// поэтому вызывающие абоненты могут совместно использовать конфигурацию прокси-сервера между
/// компонентами среды выполнения.
///
/// `listener` — это сокет, вызывающий процесс, привязанный к своему собственному прослушивателю,
/// если он у него есть — `--check-listener` исследует этот сокет, поэтому секрет, адрес и входящий
/// режим — это те, которые обслуживаются, а не копии, которые пользователю приходится повторять
/// вручную.
pub async fn run_check_with_outbound(
    config: &Config,
    outbound: &OutboundConnector,
    listener: Option<SocketAddr>,
) -> bool {
    let cf_timeout = Duration::from_secs(config.cf_connect_timeout);
    let cf_opts = CfDialOpts {
        cf_ips: &config.cf_ips,
        disable_tls: config.cf_disable_tls,
        fail_cooldown: Duration::from_secs(config.cf_fail_cooldown),
    };
    let upstream_timeout = Duration::from_secs(config.upstream_connect_timeout);
    let skip_tls = config.skip_tls_verify;

    let sep = "=".repeat(60);
    println!("{}", sep);
    println!("  tg-ws-proxy connectivity check");
    println!("{}", sep);

    let cf_worker_domains = config.cf_worker_domains();

    // Все, что было предложено исследовать в ходе этого запуска. Запуск, каждая проверка которого
    // оказывалась пропуском, ничего не проверял, а код выхода — это то, что считывают сценарии и
    // проверки работоспособности.
    let requested = config.cf_domains.len()
        + cf_worker_domains.len()
        + config.mtproto_proxies.len()
        + usize::from(config.check_listener);

    if requested == 0 {
        println!();
        println!("  Nothing to check.");
        println!(
            "  Configure --cf-domain, --cf-worker-domain, --mtproto-proxy \
             and/or --check-listener and re-run."
        );
        println!("{}", sep);
        return true;
    }

    let mut all_ok = true;

    // ── Зонды домена облачных бликов ─────────────────────────────────────────
    if !config.cf_domains.is_empty() {
        println!();
        println!("Cloudflare proxy domains (DC2 WebSocket probe):");

        for domain in &config.cf_domains {
            let status = probe_cf_domain(
                domain,
                skip_tls,
                cf_timeout,
                outbound,
                cf_opts,
                config.cf_http_fallback,
            )
            .await;
            status.print_result(&format!("kws2.{domain}"));

            if !status.is_ok() {
                all_ok = false;
            }
        }
    }

    // ── Зонд Cloudflare Worker ─────────────────────────────────────────
    if !cf_worker_domains.is_empty() {
        println!();
        println!("Cloudflare Worker domains (DC2 TCP tunnel probe):");
        for domain in cf_worker_domains {
            let status = probe_cf_worker(domain, skip_tls, cf_timeout, outbound, cf_opts).await;
            status.print_result(domain);

            if !status.is_ok() {
                all_ok = false;
            }
        }
    }

    // ── Прокси-зонды MTProto.
    if !config.mtproto_proxies.is_empty() {
        println!();
        println!("Upstream MTProto proxies:");

        for proxy in &config.mtproto_proxies {
            let label = format!("{}:{}  [{}]", proxy.host, proxy.port, proxy_kind(proxy));
            let status = probe_mtproto_proxy(proxy, upstream_timeout, outbound).await;
            status.print_result(&label);

            if !status.is_ok() {
                all_ok = false;
            }
        }
    }

    // ── Собственный зонд прослушивателя ─────────────────────────────────────────────── `listener`
    // - это сокет, который вызывающий объект связывает с этим процессом. Без него нам нечего
    // исследовать: зонд касается прослушивателя и маршрутизации, которой на самом деле служит эта
    // конфигурация.
    let mut skipped = 0usize;
    if config.check_listener {
        println!();
        println!("Own listener (end-to-end MTProto probe):");

        match listener {
            // Зонд связан с сокетом, который обслуживает этот процесс: без него нечего проверять, и
            // такое утверждение лучше, чем сообщение о проходе для зонда, который никогда не
            // запускался.
            None => {
                println!("[FAIL]  no bound socket — run it in the process that listens");
                all_ok = false;
            }
            Some(addr) => {
                let target = probe_addr(addr);
                // Напечатано после возвращения зонда целиком: в этом режиме обслуживающий
                // прокси-сервер регистрируется на одном и том же стандартном выводе, а прогрев пула
                // плюс собственное соединение зонда в противном случае оказались бы в середине этой
                // строки.
                let label = format!("  {:40}  ... ", target);

                // Прослушиватель, настроенный для FakeTLS, считывает запись TLS раньше всего
                // остального, поэтому она скорее пропускается, чем дает сбой: простой зонд не может
                // с ним связаться, и в случае сбоя будет виновата конфигурация, которая работает
                // для его клиентов.
                if config.normalized_listen_faketls_domain().is_some() {
                    println!(
                        "{label}[SKIP]  FakeTLS listener: this probe speaks the plain transport"
                    );
                    skipped += 1;
                } else {
                    // Холодный маршрут может потратить каждый тайм-аут соединения в лестнице до
                    // того, как DC ответит — одна только попытка прямого WS может сжечь
                    // `--ws-connect-timeout` в сети с черной дырой — поэтому ожидание покрывает
                    // сумму, а не бюджет рукопожатия.
                    let reply_timeout = Duration::from_secs(
                        config.handshake_timeout
                            + config.ws_connect_timeout
                            + config.cf_connect_timeout
                            + config.upstream_connect_timeout
                            + config.tcp_fallback_timeout,
                    );
                    // DC 2, как и в приведенных выше исследованиях: репрезентативный центр
                    // обработки данных.
                    let secret = config.secret_bytes();
                    let status = probe_listener(target, &secret, 2, reply_timeout).await;
                    println!("{label}[{}]  {}", status.marker(), status.detail());
                    if !status.is_ok() {
                        all_ok = false;
                    }
                }
            }
        }
    }

    // ── Итог ──────────────────────────────────────────────────────────────
    println!();
    println!("{}", sep);
    if !all_ok {
        println!("  Result: one or more checks FAILED");
    } else if requested == skipped {
        // Пропуск – это не пропуск. Код выхода — это то, что считывают сценарии и проверки
        // работоспособности, а пропущенный запуск ничего не подтвердил.
        println!("  Result: nothing was checked — every requested probe was skipped");
        all_ok = false;
    } else {
        println!("  Result: all checks passed");
    }
    println!("{}", sep);

    all_ok
}

#[cfg(test)]
mod tests;
