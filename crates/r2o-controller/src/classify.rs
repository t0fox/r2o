//! Основные средства классификации DPI и дерево решений TCP из `r2o/detect`.

pub use crate::classify_measured::{plan_bytes_for_poison, plan_for_poison, plan_text_for_poison};

use std::net::{IpAddr, SocketAddr};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use crate::response::{
    ClientHelloAck, ResponseOptions, ResponseResult, ResponseVerdict, probe_response_cancellable,
};

const TRACE_MAX: usize = 512;
const QTRACE_MAX: usize = 16;
const CLEAR_CONFIRM_REPEATS: usize = 2;

/// C `g_stop_all` (`detect/bridge.c:43-45`): липкий общий флаг остановки
/// службы. Взводится один раз и не снимается; `stop_asked` проверяет его
/// раньше флага задачи, поэтому «остановить всё» действует и на замер без
/// собственного флага.
static R2O_DETECT_STOP_ALL: AtomicBool = AtomicBool::new(false);

pub fn r2o_detect_stop_all() {
    R2O_DETECT_STOP_ALL.store(true, Ordering::Relaxed);
}

/// Прочитать общий флаг остановки. C `g_stop_all` доступен только из
/// `bridge.c`; здесь он нужен и `stop_asked`, и проверкам циклов.
pub fn r2o_detect_stop_all_requested() -> bool {
    R2O_DETECT_STOP_ALL.load(Ordering::Relaxed)
}

/// Один непрерывный диапазон данных триггера, отправляемый пробой с разрезанием.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    pub from: usize,
    pub to: usize,
}

/// Преобразовать смещения разрезов в упорядоченные непустые диапазоны данных.
///
/// C `client_offers_ts` (`core/sched.c:2286-2301`): при снятых опциях клиента
/// решает побайтный разбор (Rust получает готовый `Option<bool>` из
/// датапата), при неизвестных — профиль триггера (`!= NO_TS`).
pub fn client_offers_ts(client_profile: Option<bool>, trigger_tcp_profile: u8) -> bool {
    match client_profile {
        Some(offers) => offers,
        None => trigger_tcp_profile != r2o_core::control::TCP_PROFILE_NO_TS,
    }
}

/// C `cuts_valid` (`meas.c:109`): разрезы обязаны строго возрастать и лежать
/// внутри приветствия; любой плохой разрез — отказ всего опыта.
pub fn split_offsets_checked(cuts: &[usize], len: usize) -> Option<Vec<Span>> {
    let mut previous = 0;
    for cut in cuts {
        if *cut <= previous || *cut >= len {
            return None;
        }
        previous = *cut;
    }
    let mut spans = Vec::with_capacity(cuts.len() + 1);
    let mut from = 0;
    for cut in cuts {
        spans.push(Span { from, to: *cut });
        from = *cut;
    }
    spans.push(Span { from, to: len });
    Some(spans)
}

/// Поведение совпадает с `r2o_split_offsets`: используются первые восемь
/// корректных разрезов, дубликаты игнорируются, а границы данных не считаются разрезами.
pub fn split_offsets(cuts: &[usize], len: usize, capacity: usize) -> Vec<Span> {
    let mut cuts: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|cut| *cut > 0 && *cut < len)
        .take(8)
        .collect();
    cuts.sort_unstable();

    let mut spans = Vec::with_capacity(capacity.min(cuts.len() + 1));
    let mut previous = 0;
    for cut in cuts {
        if cut == previous {
            continue;
        }
        if spans.len() < capacity {
            spans.push(Span {
                from: previous,
                to: cut,
            });
        }
        previous = cut;
    }
    if spans.len() < capacity {
        spans.push(Span {
            from: previous,
            to: len,
        });
    }
    spans
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Accept {
    #[default]
    Any,
    ServerHello,
    TlsRecord,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trigger {
    pub name: String,
    pub payload: Vec<u8>,
    pub accept: Accept,
}

impl Trigger {
    /// Собрать триггер из произвольных байт, заданных hex-строкой.
    ///
    /// Это detect-триггер: C `r2o_trigger_raw_hex` (`detect/trigger.c:67-108`)
    /// всегда ставит `R2O_ACCEPT_ANY`, даже если первый байт похож на запись
    /// рукопожатия TLS. Правило «0x16 → ServerHello» принадлежит другому
    /// компоненту — `looks_like_tls` в `core/verdict.c:33-35` — и здесь не
    /// применяется.
    pub fn raw_hex(hex: &str) -> Result<Self, &'static str> {
        let payload = crate::trigger::parse_raw_hex(hex)?;
        Ok(Self {
            name: format!("raw:{}B", payload.len()),
            payload,
            accept: Accept::Any,
        })
    }

    /// Имя вида `tls:<sni>` даёт SNI, иначе пусто.
    pub fn sni(&self) -> &str {
        self.name.strip_prefix("tls:").unwrap_or("")
    }

    /// Собрать снятый триггер устаревшего TLS, используемый эталонным классификатором.
    pub fn tls(sni: &str) -> Result<Self, &'static str> {
        Ok(Self {
            name: format!("tls:{sni}"),
            payload: crate::hello::legacy_client_hello(sni)?,
            accept: Accept::ServerHello,
        })
    }

    /// Собрать снятый браузерный триггер TLS 1.3 для современных клиентов.
    pub fn tls13(sni: &str) -> Result<Self, &'static str> {
        Ok(Self {
            name: format!("tls:{sni}"),
            payload: crate::hello::modern_client_hello(sni)?,
            accept: Accept::ServerHello,
        })
    }

    /// Адресный профиль без расширения SNI; тип TLS и остальные байты
    /// штатного профиля сохраняются, внутренний адрес в приветствие не идёт.
    pub fn tls_without_sni(tls12: bool) -> Result<Self, &'static str> {
        let payload = crate::trigger::tls_profile_without_sni(tls12)?;
        Self::tls_client_hello("", &payload)
    }

    /// Собрать триггер из полного ClientHello, снятого с клиентского потока.
    pub fn tls_client_hello(sni: &str, client_hello: &[u8]) -> Result<Self, &'static str> {
        let tls = r2o_core::tls::parse(client_hello);
        let captured_sni = tls
            .sni_range
            .as_ref()
            .and_then(|range| client_hello.get(range.clone()));
        let sni_matches = if sni.is_empty() {
            crate::r2o_tls::r2o_tls_client_hello_without_sni(client_hello)
        } else {
            captured_sni.is_some_and(|captured| captured.eq_ignore_ascii_case(sni.as_bytes()))
        };
        if !tls.is_client_hello
            || tls.extensions_truncated
            || tls.record_end != Some(client_hello.len())
            || !sni_matches
        {
            return Err("снятый TLS ClientHello неполон или его SNI не совпадает с целью");
        }
        Ok(Self {
            name: format!("tls:{sni}"),
            payload: client_hello.to_vec(),
            accept: Accept::ServerHello,
        })
    }
}

/// Снимок аргумента `r2o_hello` крючка `r2o_detect_sched_tcp*`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R2oBridgeHello<'a> {
    pub bytes: Option<&'a [u8]>,
    pub tcp_known: bool,
    pub tcp_options: &'a [u8],
    pub snapped: bool,
}

/// Вход production-моста C `bridge_input` (`detect/bridge.c:116-255`).
#[derive(Clone, Debug)]
pub struct R2oBridgeInput<'a> {
    pub ip: &'a str,
    pub port: u16,
    pub trigger: R2oBridgeHello<'a>,
    /// C выводит имя триггера из SNI нагрузки. Discovery уже проверил
    /// совпадение снятого ClientHello с целью (и ECH-именем), поэтому
    /// передаёт это имя явно; `None` оставляет донорский вывод из SNI.
    pub trigger_name: Option<&'a str>,
    pub control: Option<&'a [u8]>,
    pub white: Option<&'a [u8]>,
    pub mark: Option<u32>,
    pub repeats: usize,
    pub gap_us: u32,
    pub wait_ms: u32,
    pub stop: Option<Arc<AtomicBool>>,
    /// Снятый профиль клиента, если байты TCP-опций
    /// недоступны. При `tcp_known` Rust разбирает сами байты, как C.
    pub client_tcp_has_timestamps: Option<bool>,
}

/// Результат `bridge_input`: заполненные `r2o_trigger`/`r2o_opts`/адрес.
#[derive(Clone, Debug)]
pub struct R2oBridgeProducts {
    pub trigger: Option<Trigger>,
    pub options: ClassifyOptions,
    pub decoy: Option<Vec<u8>>,
    pub decoy_cloned: bool,
    pub addr: String,
    pub owns_search: bool,
    pub error: Option<String>,
    pub client_tcp_known: bool,
    pub client_tcp_options: Vec<u8>,
    pub client_tcp_has_timestamps: Option<bool>,
    pub snapped: bool,
}

/// Разобрать набор
/// TCP-опций клиента и ответить, предлагает ли он метку времени (вид 8).
pub fn r2o_trigger_offers_ts(options: &[u8]) -> bool {
    let mut offset = 0;
    while offset < options.len() {
        let kind = options[offset];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            offset += 1;
            continue;
        }
        if offset + 2 > options.len() {
            return false;
        }
        let length = usize::from(options[offset + 1]);
        if length < 2 || length > options.len() - offset {
            return false;
        }
        if kind == 8 && length == 10 {
            return true;
        }
        offset += length;
    }
    false
}

/// C Клон `bridge_input` снятого ClientHello с элементом управления SNI
/// (`detect/bridge.c:215-235`). Возвращает (байты приманки, признак клона);
/// `None` — приманка-клон не собралась, и `r2o_opts_decoy` берёт control.
pub(crate) fn select_bridge_decoy(
    trigger: &[u8],
    control: Option<&[u8]>,
    trigger_snapped: bool,
) -> (Option<Vec<u8>>, bool) {
    if !trigger_snapped || trigger.len() <= 5 || trigger[0] != 0x16 {
        return (None, false);
    }
    let Some(control) = control.filter(|control| control.len() >= 2) else {
        return (None, false);
    };
    let Some((offset, length)) = crate::hello::sni_bounds(control) else {
        return (None, false);
    };
    let Some(name) = control.get(offset..offset.saturating_add(length)) else {
        return (None, false);
    };
    if name.is_empty() || name.len() >= 256 || name.contains(&0) {
        return (None, false);
    }
    let Some(clone) = crate::hello::rename_sni(trigger, name) else {
        return (None, false);
    };
    (Some(clone), true)
}

/// Production-эквивалент C `bridge_input` (`detect/bridge.c:116-255`):
/// собрать `r2o_trigger`/`r2o_opts` из аргументов крючка планировщика.
pub fn r2o_bridge_input(input: R2oBridgeInput<'_>) -> R2oBridgeProducts {
    // C `memset(optp, 0, ...)`: мост не подставляет умолчания сам, это
    // делает `r2o_opts_defaults` в начале прогона.
    let mut options = ClassifyOptions::default();
    options.repeats = 0;
    options.timeout = Duration::ZERO;
    options.write_gap = Duration::ZERO;
    options.long_gap = Duration::ZERO;
    options.mark = None;
    options.control = None;
    options.white = None;
    options.cancel = None;
    options.client_tcp_has_timestamps = None;
    let mut products = R2oBridgeProducts {
        trigger: None,
        options,
        decoy: None,
        decoy_cloned: false,
        addr: String::new(),
        // C ставит owns_search до любых проверок: сбой старта исходного
        // инструмента не передаёт поиск другой реализации.
        owns_search: true,
        error: None,
        client_tcp_known: false,
        client_tcp_options: Vec::new(),
        client_tcp_has_timestamps: input.client_tcp_has_timestamps,
        snapped: input.trigger.snapped,
    };

    let Some(bytes) = input.trigger.bytes else {
        products.error = Some("мерить нечем: снятого приветствия нет или оно не по размеру".into());
        return products;
    };
    if bytes.len() < 2 || bytes.len() > 16_384 {
        products.error = Some("мерить нечем: снятого приветствия нет или оно не по размеру".into());
        return products;
    }

    let mut trigger = Trigger {
        name: String::new(),
        payload: bytes.to_vec(),
        accept: Accept::ServerHello,
    };
    if let Some(name) = input.trigger_name {
        trigger.name = name.to_owned();
    } else if let Some((offset, length)) = crate::hello::sni_bounds(bytes)
        && length > 0
        && length <= 253
        && let Some(sni) = bytes.get(offset..offset.saturating_add(length))
        && !sni.contains(&0)
        && let Ok(sni) = std::str::from_utf8(sni)
    {
        trigger.name = format!("tls:{sni}");
    }

    if input.trigger.tcp_known && input.trigger.tcp_options.len() <= 40 {
        products.client_tcp_known = true;
        products.client_tcp_options = input.trigger.tcp_options.to_vec();
        products.client_tcp_has_timestamps =
            Some(r2o_trigger_offers_ts(&products.client_tcp_options));
    }

    let mut control = None;
    if let Some(bytes) = input
        .control
        .filter(|bytes| (2..=16_384).contains(&bytes.len()))
    {
        control = Some(Trigger {
            name: "control".into(),
            payload: bytes.to_vec(),
            accept: Accept::TlsRecord,
        });
        products.options.control = control.clone();
        products.options.control_vouched = false;
    }

    let (decoy, cloned) = select_bridge_decoy(
        &trigger.payload,
        control.as_ref().map(|control| control.payload.as_slice()),
        input.trigger.snapped,
    );
    products.decoy = decoy;
    products.decoy_cloned = cloned;

    if let Some(bytes) = input
        .white
        .filter(|bytes| (2..=16_384).contains(&bytes.len()))
    {
        products.options.white = Some(Trigger {
            name: "white".into(),
            payload: bytes.to_vec(),
            accept: Accept::TlsRecord,
        });
    }

    products.options.repeats = input.repeats;
    products.options.write_gap = Duration::from_millis(u64::from(input.gap_us / 1000));
    products.options.timeout = Duration::from_millis(u64::from(input.wait_ms));
    products.options.mark = input.mark;
    products.options.cancel = input.stop;
    products.options.trigger_snapped = input.trigger.snapped;
    products.options.client_tcp_has_timestamps = products.client_tcp_has_timestamps;
    products.addr = if input.ip.contains(':') {
        format!("[{}]:{}", input.ip, input.port)
    } else {
        format!("{}:{}", input.ip, input.port)
    };
    products.trigger = Some(trigger);
    products
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Poison {
    pub name: String,
    pub ttl: i32,
    pub badsum: bool,
    pub seq_shift: i32,
    pub md5: bool,
    pub decoy_hello: bool,
    pub disorder: bool,
    pub disorder_pos: i32,
    pub tcp_ts: bool,
    pub ip_id_zero: bool,
    /// TTL по измеренному пути — тоже подделка.
    pub autottl: bool,
    /// Поправка к измеренному TTL.
    pub autottl_delta: i32,
    /// Минимум autottl, 0 — не задан.
    pub autottl_min: i32,
    /// Максимум autottl, 0 — не задан.
    pub autottl_max: i32,
    /// Поднять опцию метки в начало TCP options.
    pub tcp_ts_up: bool,
    pub gap_ms: i32,
    pub syn_data: bool,
    pub oob: bool,
    pub fake_between: bool,
    pub repeats: i32,
    pub seqovl_exact: bool,
    pub seqovl: i32,
    pub split_pos: i32,
    /// Размер куска TCP-потока: приветствие уходит несколькими короткими
    /// сегментами. Сервер собирает поток как обычно, а разбор DPI рвётся.
    pub chunk: i32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TriState {
    #[default]
    Unset,
    False,
    True,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DpiProps {
    pub reassembles: TriState,
    pub parses_l7: TriState,
    pub validates_checksum: TriState,
    pub tolerates_reorder: TriState,
    pub tolerates_left_overlap: TriState,
    pub counts_duplicates: TriState,
    pub inspects_syn: TriState,
    pub validates_md5: TriState,
    pub validates_seq_window: TriState,
    pub validates_timestamps: TriState,
    pub overlap_covers_sni: TriState,
    pub hop_ttl: Option<i32>,
}

/// C `props_text` (`core/sched.c:5349-5357`): тройственное значение словами.
pub const fn r2o_props_value_text(value: TriState) -> &'static str {
    match value {
        TriState::Unset => "не измерено",
        TriState::False => "нет",
        TriState::True => "да",
    }
}

/// C `props_text`: вектор свойств словами в порядке C
/// (перекрытие слева, дубликаты, порядок, контрольная сумма, разбор).
pub fn r2o_props_text(properties: &DpiProps) -> String {
    format!(
        "перекрытие слева={}, счёт дубликатов={}, порядок сегментов={}, контрольная сумма={}, разбор протокола={}",
        r2o_props_value_text(properties.tolerates_left_overlap),
        r2o_props_value_text(properties.counts_duplicates),
        r2o_props_value_text(properties.tolerates_reorder),
        r2o_props_value_text(properties.validates_checksum),
        r2o_props_value_text(properties.parses_l7),
    )
}

/// Записать только свойства, подтверждённые всеми успешными пробами искажения.
pub fn note_props_hit(properties: &mut DpiProps, poison: &Poison) {
    if poison.badsum {
        properties.validates_checksum = TriState::False;
    } else if poison.ttl > 0 {
        properties.hop_ttl = Some(poison.ttl);
    } else if poison.disorder {
        properties.tolerates_reorder = TriState::False;
    } else if poison.seqovl > 0 {
        properties.tolerates_left_overlap = TriState::False;
    }
    if poison.decoy_hello {
        properties.parses_l7 = TriState::True;
    }
}

/// Неудачная проба подтверждает только проверенные случаи порядка и допустимого перекрытия.
pub fn note_props_miss(properties: &mut DpiProps, poison: &Poison) {
    if poison.disorder {
        properties.tolerates_reorder = TriState::True;
    } else if poison.seqovl > 0 && !poison.decoy_hello {
        properties.tolerates_left_overlap = TriState::True;
    }
}

impl Poison {
    /// Сравнить гипотезы как C `r2o_poison_same`: имя игнорируется, а ноль и
    /// один повтор считаются одинаковым числом передач.
    pub fn same_hypothesis(&self, other: &Self) -> bool {
        poison_same(self, other)
    }
}

fn add_poison(list: &mut Vec<Poison>, name: impl Into<String>) -> &mut Poison {
    list.push(Poison {
        name: name.into(),
        ..Poison::default()
    });
    list.last_mut().expect("just pushed poison")
}

fn build_poisons() -> Vec<Poison> {
    let mut list = Vec::with_capacity(85);
    add_poison(&mut list, "seqovl-1").seqovl = 1;
    {
        let poison = add_poison(&mut list, "badsum-x2-g20");
        poison.badsum = true;
        poison.repeats = 2;
        poison.gap_ms = 20;
    }
    {
        let poison = add_poison(&mut list, "badsum-x2-g80");
        poison.badsum = true;
        poison.repeats = 2;
        poison.gap_ms = 80;
    }
    {
        let poison = add_poison(&mut list, "badsum-x7");
        poison.badsum = true;
        poison.repeats = 7;
    }
    add_poison(&mut list, "disorder").disorder = true;
    {
        let poison = add_poison(&mut list, "disorder-pos2");
        poison.disorder = true;
        poison.disorder_pos = 2;
    }
    add_poison(&mut list, "badsum").badsum = true;
    add_poison(&mut list, "md5").md5 = true;
    add_poison(&mut list, "seq-out-of-window").seq_shift = -66_000;
    add_poison(&mut list, "syndata").syn_data = true;
    add_poison(&mut list, "oob").oob = true;
    {
        let poison = add_poison(&mut list, "fakedsplit");
        poison.fake_between = true;
        poison.badsum = true;
    }
    {
        let poison = add_poison(&mut list, "fakedsplit-x7");
        poison.fake_between = true;
        poison.badsum = true;
        poison.repeats = 7;
    }

    for repeats in [7, 4, 2] {
        for (name, ttl, seqovl, exact) in [
            (format!("fake-x{repeats}+seqovl-hello"), 0, 0, true),
            (format!("fake-x{repeats}+seqovl-681"), 0, 681, false),
            (format!("fake-x{repeats}+ttl62+seqovl-hello"), 62, 0, true),
        ] {
            let poison = add_poison(&mut list, name);
            poison.badsum = true;
            poison.ttl = ttl;
            poison.repeats = repeats;
            poison.seqovl_exact = exact;
            poison.seqovl = seqovl;
            poison.decoy_hello = true;
        }
    }
    {
        let poison = add_poison(&mut list, "seqovl-hello");
        poison.seqovl_exact = true;
        poison.decoy_hello = true;
    }
    {
        let poison = add_poison(&mut list, "seqovl-hello+disorder");
        poison.seqovl_exact = true;
        poison.decoy_hello = true;
        poison.disorder = true;
    }
    {
        let poison = add_poison(&mut list, "seqovl-hello+disorder+badsum");
        poison.seqovl_exact = true;
        poison.decoy_hello = true;
        poison.disorder = true;
        poison.badsum = true;
    }
    for overlap in [1, 336, 681] {
        for (suffix, decoy, badsum) in [
            ("", false, false),
            ("+hello", true, false),
            ("+badsum", false, true),
        ] {
            let poison = add_poison(&mut list, format!("seqovl-{overlap}+disorder{suffix}"));
            poison.seqovl = overlap;
            poison.disorder = true;
            poison.decoy_hello = decoy;
            poison.badsum = badsum;
        }
    }
    for overlap in [2, 4, 8, 16, 64, 336, 681] {
        add_poison(&mut list, format!("seqovl-{overlap}")).seqovl = overlap;
        let poison = add_poison(&mut list, format!("seqovl-{overlap}+hello"));
        poison.seqovl = overlap;
        poison.decoy_hello = true;
    }
    for gap in [0, 20, 80, 300] {
        for repeats in [2, 3, 4, 7] {
            let poison = Poison {
                name: format!("badsum-x{repeats}-g{gap}"),
                badsum: true,
                repeats,
                gap_ms: gap,
                ..Poison::default()
            };
            if !list
                .iter()
                .any(|previous| previous.same_hypothesis(&poison))
            {
                list.push(poison);
            }
        }
    }
    for ttl in [62, 60, 58, 55, 50, 40, 20, 8] {
        add_poison(&mut list, format!("ttl-{ttl}")).ttl = ttl;
        let poison = add_poison(&mut list, format!("badsum+ttl-{ttl}"));
        poison.ttl = ttl;
        poison.badsum = true;
    }
    {
        let poison = add_poison(&mut list, "disorder+badsum");
        poison.disorder = true;
        poison.badsum = true;
    }
    {
        let poison = add_poison(&mut list, "disorder+badsum+hello");
        poison.disorder = true;
        poison.badsum = true;
        poison.decoy_hello = true;
    }
    for ttl in [62, 58, 50] {
        let poison = add_poison(&mut list, format!("disorder+badsum+ttl-{ttl}"));
        poison.disorder = true;
        poison.badsum = true;
        poison.ttl = ttl;
    }
    {
        let poison = add_poison(&mut list, "badsum+ts");
        poison.badsum = true;
        poison.tcp_ts = true;
    }
    {
        let poison = add_poison(&mut list, "badsum+ipid");
        poison.badsum = true;
        poison.ip_id_zero = true;
    }
    {
        let poison = add_poison(&mut list, "badsum+hello");
        poison.badsum = true;
        poison.decoy_hello = true;
    }
    list
}

/// Неизменяемый порядок эталона для перебора raw-искажений при поиске.
pub fn poisons() -> &'static [Poison] {
    static POISONS: OnceLock<Vec<Poison>> = OnceLock::new();
    POISONS.get_or_init(build_poisons)
}

/// Поле-в-поле проекция `r2o_arm` (`detect/poison.c:413-475`).
///
/// Нужна там, где измеренную гипотезу передают сборщику плана отдельной
/// структурой, а не пересчитывают поля заново. Имя в C-структуре — указатель
/// на живой результат и здесь намеренно отсутствует.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct R2oArm {
    pub seqovl: u32,
    pub seqovl_hello: bool,
    pub badsum: bool,
    pub repeats: u32,
    pub gap_ms: u32,
    pub disorder: bool,
    pub disorder_pos: u32,
    pub between: bool,
    pub ttl: u32,
    pub autottl: bool,
    pub autottl_delta: i32,
    pub autottl_min: u32,
    pub autottl_max: u32,
    pub seq_out: bool,
    pub decoy_hello: bool,
    pub md5: bool,
    pub tcpts: bool,
    pub tcpts_up: bool,
    pub ipidzero: bool,
    pub oob: bool,
    pub split_pos: u32,
}

/// Перенести измеренную гипотезу в поля плеча.
pub fn arm_from_poison(poison: &Poison) -> Result<R2oArm, String> {
    if poison.syn_data {
        return Err("данные в SYN языком плана не выражаются".into());
    }
    if poison.seq_shift != 0 && poison.seq_shift != -66_000 {
        return Err(format!(
            "сдвиг TCP seq {} не выражается флагом seq_out",
            poison.seq_shift
        ));
    }
    let mut arm = R2oArm {
        oob: poison.oob,
        badsum: poison.badsum,
        md5: poison.md5,
        repeats: poison.repeats.max(0) as u32,
        gap_ms: poison.gap_ms.max(0) as u32,
        disorder: poison.disorder,
        disorder_pos: poison.disorder_pos.max(0) as u32,
        between: poison.fake_between,
        ttl: poison.ttl.max(0) as u32,
        autottl: poison.autottl,
        autottl_delta: poison.autottl_delta,
        autottl_min: poison.autottl_min.max(0) as u32,
        autottl_max: poison.autottl_max.max(0) as u32,
        seq_out: poison.seq_shift != 0,
        decoy_hello: poison.decoy_hello,
        tcpts: poison.tcp_ts,
        tcpts_up: poison.tcp_ts_up,
        ipidzero: poison.ip_id_zero,
        split_pos: poison.split_pos.max(0) as u32,
        ..R2oArm::default()
    };
    if arm.repeats == 0 && poison_has_fake(poison) {
        arm.repeats = 1;
    }
    if poison.seqovl_exact {
        arm.seqovl_hello = true;
    } else if poison.seqovl > 0 {
        arm.seqovl = poison.seqovl as u32;
    }
    Ok(arm)
}

pub fn poison_has_fake(poison: &Poison) -> bool {
    !poison.syn_data
        && !poison.oob
        && !poison.fake_between
        && (poison.badsum
            || poison.md5
            || poison.ttl > 0
            || poison.autottl
            || poison.seq_shift != 0
            || poison.tcp_ts)
}

/// Сравнение всех полей, кроме имени; `repeats<=1`
/// нормализуется к 1.
pub fn poison_same(left: &Poison, right: &Poison) -> bool {
    let mut a = left.clone();
    let mut b = right.clone();
    a.name.clear();
    b.name.clear();
    if a.repeats <= 1 {
        a.repeats = 1;
    }
    if b.repeats <= 1 {
        b.repeats = 1;
    }
    a == b
}

pub fn poison_supports_family(poison: &Poison, family: u8) -> bool {
    family == 4 || (family == 6 && !poison.ip_id_zero)
}

/// Преобразовать одно измеренное искажение в текст стратегии эталонного nfqws2.
pub fn strategy_for_poison(poison: &Poison) -> Option<String> {
    if poison.syn_data {
        return Some("--lua-desync=syndata:payload=tls_client_hello:dir=out".into());
    }
    if poison.oob {
        return Some("--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:oob".into());
    }
    if poison.fake_between {
        let mut strategy =
            "--lua-desync=fakedsplit:payload=tls_client_hello:dir=out:pos=1".to_owned();
        if poison.badsum {
            strategy.push_str(":badsum");
        }
        push_repeats(&mut strategy, poison.repeats);
        return Some(strategy);
    }
    if poison_has_fake(poison) && (poison.seqovl > 0 || poison.seqovl_exact) {
        let mut fake = overlap_fake(poison);
        let mut overlap = if poison.seqovl_exact {
            "--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl=681:seqovl_pattern=tls_clienthello_www_google_com".to_owned()
        } else {
            let mut overlap = format!(
                "--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl={}",
                poison.seqovl
            );
            if poison.decoy_hello {
                overlap.push_str(":seqovl_pattern=tls_clienthello_www_google_com");
            }
            overlap
        };
        if poison.disorder {
            overlap.push_str(
                " --lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld",
            );
        }
        fake.push(' ');
        fake.push_str(&overlap);
        return Some(fake);
    }
    if poison.seqovl_exact {
        let mut strategy = "--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl=681:seqovl_pattern=tls_clienthello_www_google_com".to_owned();
        if poison.disorder {
            strategy.push_str(
                " --lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld",
            );
        }
        return Some(strategy);
    }
    if poison.seqovl > 0 && poison.disorder {
        let mut strategy = format!(
            "--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl={}",
            poison.seqovl
        );
        if poison.decoy_hello {
            strategy.push_str(":seqovl_pattern=tls_clienthello_www_google_com");
        }
        strategy
            .push_str(" --lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld");
        return Some(strategy);
    }
    if poison.disorder_pos > 0 {
        return Some(format!(
            "--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos={}",
            poison.disorder_pos
        ));
    }
    if poison.disorder {
        let disorder = "--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld";
        if poison_has_fake(poison) {
            let fake = disorder_fake(poison);
            return Some(format!("{fake} {disorder}"));
        }
        return Some(disorder.into());
    }
    if poison.seqovl > 0 {
        let mut strategy = format!(
            "--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl={}",
            poison.seqovl
        );
        if poison.decoy_hello {
            strategy.push_str(":seqovl_pattern=tls_clienthello_www_google_com");
        }
        return Some(strategy);
    }

    let mut fake =
        "--lua-desync=fake:payload=tls_client_hello:dir=out:blob=fake_default_tls".to_owned();
    push_repeats(&mut fake, poison.repeats);
    if poison.tcp_ts {
        fake.push_str(":tcp_ts=-1000");
    }
    if poison.ip_id_zero {
        fake.push_str(":ip_id=zero");
    }
    if poison.badsum && poison.ttl > 0 {
        fake.push_str(&format!(":badsum:ip_ttl={}", poison.ttl));
        return Some(fake);
    }
    if poison.decoy_hello {
        fake.push_str(":tls_mod=rnd,dupsid,sni=www.google.com");
    }
    if poison.badsum {
        fake.push_str(":badsum");
    } else if poison.md5 {
        fake.push_str(":tcp_md5");
    } else if poison.seq_shift != 0 {
        fake.push_str(&format!(":tcp_seq={}", poison.seq_shift));
    } else if poison.ttl > 0 {
        fake.push_str(&format!(":ip_ttl={}", poison.ttl));
    } else {
        return None;
    }
    Some(fake)
}

fn overlap_fake(poison: &Poison) -> String {
    let mut fake = "--lua-desync=fake:payload=tls_client_hello:dir=out:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com".to_owned();
    if poison.badsum {
        fake.push_str(":badsum");
    }
    if poison.ttl > 0 {
        fake.push_str(&format!(":ip_ttl={}", poison.ttl));
    }
    fake
}

fn disorder_fake(poison: &Poison) -> String {
    let mut fake =
        "--lua-desync=fake:payload=tls_client_hello:dir=out:blob=fake_default_tls".to_owned();
    if poison.decoy_hello {
        fake.push_str(":tls_mod=rnd,dupsid,sni=www.google.com");
    }
    if poison.badsum {
        fake.push_str(":badsum");
    }
    if poison.ttl > 0 {
        fake.push_str(&format!(":ip_ttl={}", poison.ttl));
    }
    push_repeats(&mut fake, poison.repeats);
    fake
}

fn push_repeats(strategy: &mut String, repeats: i32) {
    if repeats > 1 {
        strategy.push_str(&format!(":repeats={repeats}"));
    }
}

/// C `core/verdict.c:looks_like_tls`: первый байт — TLS handshake.
///
/// Это правило core-вердикта, а не detect-триггера: `Trigger::raw_hex`
/// остаётся `Accept::Any` (`detect/trigger.c:106`).
pub fn looks_like_tls(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0x16)
}

/// C `reverse_note` (`core/verdict.c:53-62`): оговорка к CLEAR — обратное
/// направление не проверено, кроме TLS 1.3 (MODERN), где резать нечего.
pub fn r2o_reverse_note(trigger: &Trigger) -> &'static str {
    match crate::hello::hello_shape(&trigger.payload) {
        crate::hello::HelloShape::Modern => "",
        crate::hello::HelloShape::Legacy => "; форма TLS 1.2 — обратное направление не проверено",
        crate::hello::HelloShape::Unknown => {
            "; вид приветствия не разобран — обратное направление не проверено"
        }
    }
}

/// Применить правило `r2o_trigger_accepts` эталона к принятому буферу.
pub fn trigger_accepts(accept: Accept, bytes: &[u8]) -> bool {
    match accept {
        Accept::ServerHello => {
            bytes.len() >= 6 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[5] == 0x02
        }
        Accept::TlsRecord => {
            bytes.len() >= 3 && matches!(bytes[0], 0x16 | 0x15) && bytes[1] == 0x03
        }
        Accept::Any => !bytes.is_empty(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProbeError {
    DialTimeout(String),
    RawConnectTimeout {
        message: String,
        peer: SocketAddr,
    },
    Transport(String),
    /// Локальный маршрут до цели отсутствует: `ENETUNREACH`,
    /// `EHOSTUNREACH`, `EADDRNOTAVAIL`, `EAFNOSUPPORT`. Это отказ
    /// этажа IP/маршрута, а не ответ фильтра.
    NoRoute(String),
    Local(String),
    Unsupported(String),
}

impl ProbeError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::DialTimeout(message)
            | Self::RawConnectTimeout { message, .. }
            | Self::Transport(message)
            | Self::NoRoute(message)
            | Self::Local(message)
            | Self::Unsupported(message) => message,
        }
    }

    fn is_dial_timeout(&self) -> bool {
        match self {
            Self::DialTimeout(_) => true,
            Self::Transport(message) => is_dial_timeout_text(message),
            _ => false,
        }
    }

    fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported(_))
    }

    /// Локальная причина: нет маршрута или исчерпаны ресурсы процесса.
    /// Такой исход нельзя выдавать за отказ удалённой стороны.
    fn is_local_failure(&self) -> bool {
        matches!(self, Self::NoRoute(_) | Self::Local(_))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
    /// Исходное имя TLS, независимое от управляющей нагрузки, используемой в вопросе.
    pub(crate) tls_name: String,
}

impl ProbeTarget {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            tls_name: String::new(),
        }
    }

    pub fn with_tls_name(mut self, name: &str) -> Self {
        self.tls_name = name.to_owned();
        self
    }
}

pub struct ProbeRequest<'a> {
    pub target: &'a ProbeTarget,
    pub trigger: &'a Trigger,
    pub cuts: &'a [usize],
    pub gap: Duration,
    pub timeout: Duration,
    pub mark: Option<u32>,
    pub no_raw: bool,
    pub client_tcp_has_timestamps: Option<bool>,
    pub cancel: Option<&'a AtomicBool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeOutcome {
    Accepted,
    Rejected,
    Unproven,
    AcceptedUnmarked,
    RejectedUnmarked,
    UnprovenUnmarked,
}

impl ProbeOutcome {
    fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted | Self::AcceptedUnmarked)
    }

    fn is_unmarked(self) -> bool {
        matches!(
            self,
            Self::AcceptedUnmarked | Self::RejectedUnmarked | Self::UnprovenUnmarked
        )
    }

    pub(crate) fn with_mark_status(self, marked: bool) -> Self {
        match (self, marked) {
            (Self::Accepted, false) | (Self::AcceptedUnmarked, false) => Self::AcceptedUnmarked,
            (Self::Rejected, false) | (Self::RejectedUnmarked, false) => Self::RejectedUnmarked,
            (Self::Unproven, false) | (Self::UnprovenUnmarked, false) => Self::UnprovenUnmarked,
            (Self::AcceptedUnmarked, true) => Self::Accepted,
            (Self::RejectedUnmarked, true) => Self::Rejected,
            (Self::UnprovenUnmarked, true) => Self::Unproven,
            (outcome, true) => outcome,
        }
    }
}

/// Интерфейс ввода-вывода классификатора. Рабочая реализация использует
/// помеченные сокеты TCP; тестовые реализации проходят то же дерево решений.
pub trait ProbeBackend {
    fn probe(&mut self, request: ProbeRequest<'_>) -> Result<bool, ProbeError>;

    fn probe_outcome(&mut self, request: ProbeRequest<'_>) -> Result<ProbeOutcome, ProbeError> {
        self.probe(request).map(|accepted| {
            if accepted {
                ProbeOutcome::Accepted
            } else {
                ProbeOutcome::Rejected
            }
        })
    }

    fn tcp_control_peer(
        &mut self,
        _peer: SocketAddr,
        _: &str,
        _timeout: Duration,
        _mark: Option<u32>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<(), ProbeError> {
        Err(ProbeError::Unsupported(
            "TCP control fallback is unavailable in this probe backend".into(),
        ))
    }

    fn neutral_ack(
        &mut self,
        _target: &ProbeTarget,
        _timeout: Duration,
        _mark: Option<u32>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<bool, ProbeError> {
        Err(ProbeError::Unsupported(
            "подтверждение TCP-данных не наблюдается на этой платформе".into(),
        ))
    }

    fn client_hello_ack(
        &mut self,
        _target: &ProbeTarget,
        _hello: &[u8],
        _timeout: Duration,
        _mark: Option<u32>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<ClientHelloAck, ProbeError> {
        Err(ProbeError::Unsupported(
            "подтверждение ACK ClientHello не наблюдается на этой платформе".into(),
        ))
    }

    fn raw_supported(&self) -> bool {
        false
    }

    fn sweep_poisons(
        &mut self,
        _target: &ProbeTarget,
        _trigger: &Trigger,
        _options: &ClassifyOptions,
        _result: &mut ClassifyResult,
    ) -> Result<Option<PoisonHit>, ProbeError> {
        Ok(None)
    }

    fn sweep_poisons_with_progress(
        &mut self,
        target: &ProbeTarget,
        trigger: &Trigger,
        options: &ClassifyOptions,
        result: &mut ClassifyResult,
        _progress: &mut dyn FnMut(&str, usize, usize, usize),
    ) -> Result<Option<PoisonHit>, ProbeError> {
        self.sweep_poisons(target, trigger, options, result)
    }
}

/// Рабочая реализация проб через сокеты и переносимого дерева решений TCP.
pub struct TcpProbeBackend;

impl ProbeBackend for TcpProbeBackend {
    fn probe(&mut self, request: ProbeRequest<'_>) -> Result<bool, ProbeError> {
        self.probe_outcome(request).map(ProbeOutcome::is_accepted)
    }

    fn probe_outcome(&mut self, request: ProbeRequest<'_>) -> Result<ProbeOutcome, ProbeError> {
        crate::response::probe_trigger(
            request.target,
            request.trigger,
            request.cuts,
            request.gap,
            request.timeout,
            request.mark,
            request.no_raw,
            request.client_tcp_has_timestamps,
            request.cancel,
        )
    }

    fn neutral_ack(
        &mut self,
        target: &ProbeTarget,
        timeout: Duration,
        mark: Option<u32>,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, ProbeError> {
        crate::response::probe_neutral_ack(target, timeout, mark, cancel)
    }

    fn client_hello_ack(
        &mut self,
        target: &ProbeTarget,
        hello: &[u8],
        timeout: Duration,
        mark: Option<u32>,
        cancel: Option<&AtomicBool>,
    ) -> Result<ClientHelloAck, ProbeError> {
        crate::response::probe_client_hello_ack(target, hello, timeout, mark, cancel)
    }

    fn tcp_control_peer(
        &mut self,
        peer: SocketAddr,
        tls_name: &str,
        timeout: Duration,
        mark: Option<u32>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), ProbeError> {
        crate::response::probe_tcp_control_peer(peer, tls_name, timeout, mark, cancel)
    }

    fn raw_supported(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            crate::raw_probe::raw_supported()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn sweep_poisons(
        &mut self,
        target: &ProbeTarget,
        trigger: &Trigger,
        options: &ClassifyOptions,
        result: &mut ClassifyResult,
    ) -> Result<Option<PoisonHit>, ProbeError> {
        #[cfg(target_os = "linux")]
        {
            crate::raw_probe::sweep_poisons(target, trigger, options, result, &mut |_, _, _, _| {})
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (target, trigger, options, result);
            Ok(None)
        }
    }

    fn sweep_poisons_with_progress(
        &mut self,
        target: &ProbeTarget,
        trigger: &Trigger,
        options: &ClassifyOptions,
        result: &mut ClassifyResult,
        progress: &mut dyn FnMut(&str, usize, usize, usize),
    ) -> Result<Option<PoisonHit>, ProbeError> {
        #[cfg(target_os = "linux")]
        {
            crate::raw_probe::sweep_poisons(target, trigger, options, result, progress)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (target, trigger, options, result, progress);
            Ok(None)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoisonHit {
    pub name: String,
    pub strategy: String,
    /// Канонический текст для компиляции `plan`, пригодный для хранения в каталоге.
    pub plan_text: String,
    /// Проверенная программа R2OP, полученная из успешной измеренной гипотезы.
    pub plan: Vec<u8>,
    /// Пауза между копиями, которую движок не умеет.
    pub gap_ms: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuestionOutcome {
    Unknown,
    No,
    Yes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuestionTrace {
    pub label: String,
    pub sent: u8,
    pub answered: u8,
    pub outcome: QuestionOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnplannablePoison {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ClassifyOptions {
    pub repeats: usize,
    pub probe_limit: usize,
    pub timeout: Duration,
    pub write_gap: Duration,
    pub long_gap: Duration,
    pub allow_loopback: bool,
    pub no_raw: bool,
    /// Используйте семантику `r2o_classify_run` вместо основного отменяемого пути.
    pub full_detect_semantics: bool,
    /// Подтвердите успешную очистку с помощью двух дополнительных датчиков.
    pub confirm_clear: bool,
    /// Остановить базовую серию после подтверждённых противоположных исходов.
    pub stop_on_mixed_baseline: bool,
    /// Ограничьте чистую ядовую очистку одной гипотезой, как это делает R2O `--only`.
    pub only_poison: Option<String>,
    /// Пропустите эти точные имена в свойствах, составлении и обычных проверках на яды.
    pub skip_poisons: Vec<String>,
    pub control: Option<Trigger>,
    pub white: Option<Trigger>,
    pub control_vouched: bool,
    /// Снятый с клиентского потока профиль, а не созданный профиль-заготовка.
    pub trigger_snapped: bool,
    /// Профиль временной метки TCP, полученный с помощью триггера клиента; `None` использует
    /// профиль локального стека.
    pub client_tcp_has_timestamps: Option<bool>,
    /// `None` использует метку обхода r2o; `Some(0)` отключает маркировку.
    pub mark: Option<u32>,
    pub cancel: Option<Arc<AtomicBool>>,
    pub seed_whole: Option<SeedWhole>,
    pub run_checkpoint: Option<Arc<std::sync::Mutex<ClassifyCheckpoint>>>,
    /// Режим both, ещё не перенесённый.
    pub cross_check_tls12: bool,
}

#[derive(Debug, Default)]
pub struct ClassifyCheckpoint {
    context: Option<CheckpointContext>,
    questions: Vec<CheckpointQuestion>,
    previous_questions: usize,
    bytes: usize,
}

#[derive(Debug)]
struct CheckpointContext {
    target: ProbeTarget,
    trigger: Trigger,
    profile: TriggerProfile,
    control: Option<Trigger>,
    white: Option<Trigger>,
    route: (Option<u32>, Option<bool>, bool, bool),
}

/// Стабильная часть профиля клиента: версия/форма TLS и положение SNI, но не
/// случайные байты конкретного ClientHello. Она позволяет переиспользовать
/// независимые от сеанса ответы (например, whole), не смешивая разные формы.
#[derive(Clone, Debug, Eq, PartialEq)]
struct TriggerProfile {
    accept: Accept,
    name: String,
    payload_len: usize,
    sni: String,
    sni_range: Option<(usize, usize)>,
    is_tls13: bool,
    ech_offer: bool,
    raw_payload_digest: Option<u64>,
}

fn trigger_payload_digest(payload: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in payload {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn trigger_profile_digest(trigger: &Trigger) -> u64 {
    let profile = trigger_profile(trigger);
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut feed = |bytes: &[u8]| {
        hash ^= u64::from(bytes.len() as u8);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    feed(&[match profile.accept {
        Accept::Any => 0,
        Accept::ServerHello => 1,
        Accept::TlsRecord => 2,
    }]);
    feed(profile.name.as_bytes());
    feed(&(profile.payload_len as u64).to_be_bytes());
    feed(profile.sni.as_bytes());
    match profile.sni_range {
        Some((start, end)) => {
            feed(&[1]);
            feed(&(start as u64).to_be_bytes());
            feed(&(end as u64).to_be_bytes());
        }
        None => feed(&[0]),
    }
    feed(&[
        u8::from(profile.is_tls13),
        u8::from(profile.ech_offer),
        u8::from(profile.raw_payload_digest.is_some()),
    ]);
    if let Some(digest) = profile.raw_payload_digest {
        feed(&digest.to_be_bytes());
    }
    hash
}

fn complete_client_hello(trigger: &Trigger) -> r2o_core::tls::TlsInfo {
    let parsed = r2o_core::tls::parse(&trigger.payload);
    if parsed.is_client_hello
        && parsed.record_end == Some(trigger.payload.len())
        && !parsed.extensions_truncated
    {
        parsed
    } else {
        r2o_core::tls::TlsInfo::default()
    }
}

fn trigger_profile(trigger: &Trigger) -> TriggerProfile {
    let parsed = complete_client_hello(trigger);
    if parsed.is_client_hello {
        TriggerProfile {
            accept: trigger.accept,
            name: trigger.name.clone(),
            payload_len: trigger.payload.len(),
            sni: trigger.sni().to_ascii_lowercase(),
            sni_range: parsed
                .sni_range
                .as_ref()
                .map(|range| (range.start, range.end)),
            is_tls13: parsed.is_tls13,
            ech_offer: parsed.ech_offer,
            raw_payload_digest: None,
        }
    } else {
        let mut profile = TriggerProfile {
            accept: trigger.accept,
            name: trigger.name.clone(),
            payload_len: trigger.payload.len(),
            sni: String::new(),
            sni_range: None,
            is_tls13: false,
            ech_offer: false,
            raw_payload_digest: Some(trigger_payload_digest(&trigger.payload)),
        };
        if !trigger.sni().is_empty() {
            profile.sni = trigger.sni().to_ascii_lowercase();
        }
        profile
    }
}

#[derive(Debug)]
struct CheckpointQuestion {
    name: String,
    alternate_trigger: Option<Trigger>,
    cuts: Vec<usize>,
    gap: Duration,
    timeout: Duration,
    repeats: usize,
    until_pass: bool,
    pass: usize,
    fail: usize,
    raw_evidence: bool,
    /// Ответ не зависит от случайных байтов конкретного ClientHello и может
    /// переиспользоваться при совпадении стабильного профиля клиента.
    session_independent: bool,
}

impl ClassifyCheckpoint {
    const MAX_BYTES: usize = 32 * 1024;
    const MAX_QUESTIONS: usize = 32;

    fn start(&mut self, target: &ProbeTarget, trigger: &Trigger, options: &ClassifyOptions) {
        let route = (
            options.mark,
            options.client_tcp_has_timestamps,
            options.no_raw,
            options.trigger_snapped,
        );
        let profile = trigger_profile(trigger);
        if self.context.as_ref().is_some_and(|context| {
            context.target == *target
                && context.profile == profile
                && context.control == options.control
                && context.white == options.white
                && context.route == route
        }) {
            self.previous_questions = self.questions.len();
            return;
        }
        *self = Self::default();
        let bytes = target.host.len()
            + [
                Some(trigger),
                options.control.as_ref(),
                options.white.as_ref(),
            ]
            .into_iter()
            .flatten()
            .map(|input| input.name.len() + input.payload.len())
            .sum::<usize>();
        if target.host.parse::<IpAddr>().is_ok() && bytes <= Self::MAX_BYTES {
            self.context = Some(CheckpointContext {
                target: target.clone(),
                trigger: trigger.clone(),
                profile,
                control: options.control.clone(),
                white: options.white.clone(),
                route,
            });
            self.bytes = bytes;
        }
    }

    fn alternate_trigger<'a>(
        &self,
        target: &ProbeTarget,
        trigger: &'a Trigger,
    ) -> Option<Option<&'a Trigger>> {
        let context = self
            .context
            .as_ref()
            .filter(|context| &context.target == target)?;
        Some((trigger != &context.trigger).then_some(trigger))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeedWhole {
    pub input: u64,
    pub repeats: usize,
    pub pass: usize,
    pub fail: usize,
    pub errors: usize,
    pub unproven: usize,
    pub marked: bool,
    pub error: Option<String>,
}

impl SeedWhole {
    /// Частичная замена, немаркированный датчик или локальная ошибка не могут заменить какие-либо
    /// элементы управления в следующем запуске.
    pub fn all_rejected(&self) -> bool {
        self.repeats > 1
            && self.marked
            && self.pass == 0
            && self.fail == self.repeats
            && self.errors == 0
            && self.unproven == 0
            && self.error.is_none()
    }
}

/// Результат автономного вопроса целиком-ClientHello донора.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BaseProbe {
    pub seed_whole: Option<SeedWhole>,
    pub blocked: bool,
    pub probes: usize,
}

impl Default for ClassifyOptions {
    fn default() -> Self {
        Self {
            repeats: 3,
            probe_limit: usize::MAX,
            timeout: Duration::from_secs(6),
            write_gap: Duration::from_millis(60),
            long_gap: Duration::from_millis(700),
            allow_loopback: false,
            no_raw: false,
            // Production discovery наследует донорскую семантику
            // `r2o_classify_run`; R2O-ответвление включается явно только там,
            // где оно нужно (CLI всё равно задаёт оба поля).
            full_detect_semantics: true,
            confirm_clear: false,
            stop_on_mixed_baseline: false,
            only_poison: None,
            skip_poisons: Vec::new(),
            control: None,
            white: None,
            control_vouched: false,
            trigger_snapped: false,
            client_tcp_has_timestamps: None,
            mark: None,
            cancel: None,
            seed_whole: None,
            run_checkpoint: None,
            cross_check_tls12: false,
        }
    }
}

pub fn opts_skipped(options: &ClassifyOptions, name: &str) -> bool {
    options.skip_poisons.iter().any(|skip| skip == name)
}

pub fn poison_selected(options: &ClassifyOptions, name: &str) -> bool {
    options
        .only_poison
        .as_deref()
        .is_none_or(|only| only == name)
        && !opts_skipped(options, name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Clear,
    Prefix,
    WholePacket,
    Opaque,
    Inconclusive,
    Address,
    Poisonable,
    Flaky,
    Unreachable,
    Response,
    /// Путь жив, но Initial не отвечает ни цели, ни
    /// нейтральному имени — хост не обслуживает HTTP/3. Планов не предлагать.
    NoQuic,
    /// Имя разрешается в приватный адрес, замер
    /// провайдерской блокировки не проводился. Планов не предлагать.
    LocalAddress,
    /// До цели нет локального маршрута или не хватило ресурсов процесса.
    /// Это не отказ удалённой стороны; планов не предлагать.
    LocalFailure,
}

/// C `map_verdict` (`detect/classify.c:95-112`): коды `R2O_DV_*` →
/// `R2O_V_*`. POISONABLE намеренно сводится к OPAQUE: отдельный класс
/// `Verdict::Poisonable` остаётся для внутренней классификации R2O.
pub fn r2o_map_verdict(value: u8) -> Verdict {
    match value {
        1 => Verdict::Clear,
        2 => Verdict::Prefix,
        3 => Verdict::WholePacket,
        4 => Verdict::Opaque,
        5 => Verdict::Inconclusive,
        6 => Verdict::Address,
        7 => Verdict::Opaque,
        8 => Verdict::Flaky,
        9 => Verdict::Unreachable,
        10 => Verdict::Response,
        _ => Verdict::Inconclusive,
    }
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Prefix => "prefix",
            Self::WholePacket => "whole_packet",
            Self::Opaque => "opaque",
            Self::Inconclusive => "inconclusive",
            Self::Address => "address",
            Self::Poisonable => "poisonable",
            Self::Flaky => "flaky",
            Self::Unreachable => "unreachable",
            Self::Response => "response",
            Self::NoQuic => "no_quic",
            Self::LocalAddress => "local_address",
            Self::LocalFailure => "local_failure",
        }
    }

    /// Код C `r2o_verdict` (`core/include/r2o_verdict.h:62-95`). У
    /// `Poisonable` своего кода нет: detect-код 7 в планировщик не едет.
    pub const fn sched_code(self) -> u8 {
        match self {
            Self::Clear => 0,
            Self::Prefix => 1,
            Self::WholePacket => 2,
            Self::Opaque => 3,
            Self::Inconclusive => 4,
            Self::Flaky => 5,
            Self::Unreachable => 6,
            Self::Address => 7,
            Self::Response => 8,
            Self::NoQuic => 9,
            Self::LocalAddress => 10,
            Self::LocalFailure => 11,
            Self::Poisonable => 3,
        }
    }
}

/// C `verdict_name` (`core/sched.c:1681-1694`): русские строки планировщика.
/// Принимает код, чтобы неизвестное значение давало C-текст по умолчанию.
pub const fn r2o_sched_verdict_name(code: u8) -> &'static str {
    match code {
        0 => "проходит как есть",
        1 => "помогает разрез",
        2 => "нужен пакет целиком",
        3 => "решает содержимое",
        4 => "вердикта нет",
        5 => "измерению верить нельзя",
        6 => "до цели нет транспорта",
        7 => "режут адрес, а не содержимое",
        8 => "режут ответ сервера",
        9 => "хост не обслуживает HTTP/3",
        10 => "имя разрешается в приватный адрес",
        11 => "локальная ошибка маршрута или ресурса",
        _ => "неизвестный вердикт",
    }
}

/// C-имя вердикта для конкретного класса.
pub const fn r2o_sched_verdict_name_for(verdict: Verdict) -> &'static str {
    r2o_sched_verdict_name(verdict.sched_code())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub probe: String,
    pub cuts: Vec<usize>,
    pub delay: Duration,
    pub pass: usize,
    pub fail: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ClassifyResult {
    pub target: String,
    pub verdict: Verdict,
    pub reason: String,
    pub repeats: usize,
    pub probes: usize,
    /// Остаток бюджета меньше размера обязательной серии проб.
    pub probe_budget_exhausted: bool,
    pub duration: Duration,
    pub stopped: bool,
    pub boundary: Option<usize>,
    pub split_pos: Option<usize>,
    pub reassembles: Option<bool>,
    pub strategy: Option<String>,
    pub response: Option<ResponseResult>,
    pub props: DpiProps,
    pub path: Option<String>,
    pub composed: bool,
    pub hit: Option<PoisonHit>,
    pub unplannable: Vec<UnplannablePoison>,
    pub raw_usable: bool,
    pub rst_rule_failures: usize,
    pub raw_dials: u64,
    pub checkpoint_raw_evidence: bool,
    pub checkpoint_questions: usize,
    pub trace: Vec<Observation>,
    /// Ответы вопросов «свойство:*» для планировщика.
    pub qtrace: Vec<QuestionTrace>,
    /// Честные оговорки о неперенесённых режимах.
    pub notes: Vec<String>,
    /// `Unset` означает «не проверено».
    pub covers_tls12: TriState,
    rst_rule_failure_base: u64,
    raw_dial_base: u64,
}

impl ClassifyResult {
    pub(crate) fn rst_rule_failures_since_start(&self) -> u64 {
        crate::raw_probe::rst_rule_failure_count().saturating_sub(self.rst_rule_failure_base)
    }

    pub(crate) fn new(target: &str, repeats: usize) -> Self {
        Self {
            target: target.to_owned(),
            verdict: Verdict::Flaky,
            reason: String::new(),
            repeats,
            probes: 0,
            probe_budget_exhausted: false,
            duration: Duration::ZERO,
            stopped: false,
            boundary: None,
            split_pos: None,
            reassembles: None,
            strategy: None,
            response: None,
            props: DpiProps::default(),
            path: None,
            composed: false,
            hit: None,
            unplannable: Vec::new(),
            raw_usable: false,
            rst_rule_failures: 0,
            raw_dials: 0,
            checkpoint_raw_evidence: false,
            checkpoint_questions: 0,
            trace: Vec::new(),
            qtrace: Vec::new(),
            notes: Vec::new(),
            covers_tls12: TriState::Unset,
            rst_rule_failure_base: crate::raw_probe::rst_rule_failure_count(),
            raw_dial_base: current_raw_dial_count(),
        }
    }
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    errors: usize,
    /// Сколько из `errors` — локальные (маршрут/ресурсы), а не удалённый отказ.
    local_errors: usize,
    unproven: usize,
    unmarked: bool,
    mixed_early: bool,
    rechecked: bool,
    error: Option<ProbeError>,
}

#[derive(Clone, Copy)]
struct MeasureSpec<'a> {
    name: &'a str,
    cuts: &'a [usize],
    gap: Duration,
    until_pass: bool,
}

fn parse_target(target: &str) -> Result<ProbeTarget, &'static str> {
    let Some((raw_host, raw_port)) = target.rsplit_once(':') else {
        return Err("адрес не разобран, ожидается host:port");
    };
    if raw_host.is_empty() || raw_port.is_empty() || raw_host.len() >= 160 {
        return Err("адрес не разобран, ожидается host:port");
    }
    let host = if raw_host.starts_with('[') {
        let Some(host) = raw_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        else {
            return Err("адрес IPv6 не разобран");
        };
        if host.is_empty() {
            return Err("адрес IPv6 не разобран");
        }
        host
    } else {
        raw_host
    };
    if host.contains('%') {
        return Err("локальная область IPv6 не является целью замера");
    }
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| "адрес не разобран, ожидается host:port")?;
    Ok(ProbeTarget::new(host.to_owned(), port))
}

/// C `stop_asked` (`detect/bridge.c:50-55`): общий флаг службы и флаг этой
/// задачи; проверяются оба, общий — первым.
fn stopped(options: &ClassifyOptions) -> bool {
    r2o_detect_stop_all_requested()
        || options
            .cancel
            .as_ref()
            .is_some_and(|cancel| cancel.load(Ordering::Relaxed))
}

/// Результат C `r2o_detect_sched_tcp_ack` (`detect/bridge.c:548-573`):
/// код `-1/0/1` и число реально заданных соединений.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct R2oDetectAckResult {
    pub code: i32,
    pub probes: usize,
}

/// Ядро C `r2o_detect_sched_tcp_ack`: до `repeats` вызовов пробы, `-1` на
/// отмене/локальной ошибке, `1` на первом подтверждении, `0` на тишине.
/// Ошибка `Unsupported` не увеличивает `probes`, как C `-2`.
pub fn r2o_detect_sched_tcp_ack_with<F>(
    ip: &str,
    port: u16,
    mark: Option<u32>,
    timeout: Duration,
    repeats: usize,
    stop: Option<&AtomicBool>,
    mut probe: F,
) -> R2oDetectAckResult
where
    F: FnMut(&ProbeTarget, Duration, Option<u32>, Option<&AtomicBool>) -> Result<bool, ProbeError>,
{
    if ip.is_empty() || port == 0 {
        return R2oDetectAckResult {
            code: -1,
            probes: 0,
        };
    }
    let target = ProbeTarget::new(ip.to_owned(), port);
    let repeats = if repeats == 0 { 3 } else { repeats };
    let mut result = R2oDetectAckResult::default();
    for _ in 0..repeats {
        if r2o_detect_stop_all_requested() || stop.is_some_and(|stop| stop.load(Ordering::Relaxed))
        {
            result.code = -1;
            return result;
        }
        match probe(&target, timeout, mark, stop) {
            Ok(true) => {
                result.probes += 1;
                result.code = 1;
                return result;
            }
            Ok(false) => result.probes += 1,
            Err(error) if error.is_unsupported() => {
                result.code = -1;
                return result;
            }
            Err(_) => {
                result.probes += 1;
                result.code = -1;
                return result;
            }
        }
    }
    result.code = 0;
    result
}

/// Production-обёртка C `r2o_detect_sched_tcp_ack` над
/// `probe_neutral_ack`: те же коды и счётчик соединений.
pub fn r2o_detect_sched_tcp_ack(
    ip: &str,
    port: u16,
    mark: Option<u32>,
    stop: Option<&AtomicBool>,
) -> R2oDetectAckResult {
    r2o_detect_sched_tcp_ack_with(
        ip,
        port,
        mark,
        Duration::from_millis(6000),
        3,
        stop,
        |target, timeout, mark, stop| {
            crate::response::probe_neutral_ack(target, timeout, mark, stop)
        },
    )
}

fn add_observation(
    result: &mut ClassifyResult,
    probe: &str,
    cuts: &[usize],
    delay: Duration,
) -> usize {
    let observation = Observation {
        probe: probe.to_owned(),
        cuts: cuts.iter().copied().take(4).collect(),
        delay,
        pass: 0,
        fail: 0,
        error: None,
    };
    if result.trace.len() < TRACE_MAX {
        result.trace.push(observation);
        result.trace.len() - 1
    } else {
        // При переполнении возвращает последний слот,
        // и вызывающий перезаписывает его новым наблюдением.
        let last = TRACE_MAX - 1;
        result.trace[last] = observation;
        last
    }
}

fn seed_input(trigger: &Trigger, target: &ProbeTarget) -> u64 {
    let mut hash = 1_469_598_103_934_665_603_u64;
    if complete_client_hello(trigger).is_client_hello {
        // Для ClientHello вход зависит от стабильного профиля (форма, SNI,
        // геометрия), но не от случайных байт конкретного сеанса.
        let profile = trigger_profile_digest(trigger);
        for byte in profile
            .to_be_bytes()
            .into_iter()
            .chain(target.host.as_bytes().iter().copied())
        {
            hash = (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211);
        }
        hash = (hash ^ u64::from(target.port)).wrapping_mul(1_099_511_628_211);
        return hash ^ profile;
    }
    // Не-TLS триггеры сохраняют точный C-вектор по всем байтам нагрузки.
    for byte in trigger.payload.iter().chain(target.host.as_bytes()) {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(1_099_511_628_211);
    }
    hash = (hash ^ u64::from(target.port)).wrapping_mul(1_099_511_628_211);
    hash ^ trigger.payload.len() as u64
}

/// C `progress_seen` (`detect/bridge.c:261-273`): seeded-«whole» несёт счёт
/// ПРОШЛОГО прогона, зондов в этом не было — в прогресс уходят нули.
pub(crate) fn r2o_progress_seen_args(
    seeded_whole: bool,
    probe: &str,
    probes: usize,
    pass: usize,
    fail: usize,
) -> (usize, usize, usize) {
    if seeded_whole && probe == "whole" {
        (0, 0, 0)
    } else {
        (probes, pass, fail)
    }
}

fn measure<B: ProbeBackend>(
    backend: &mut B,
    target: &ProbeTarget,
    trigger: &Trigger,
    options: &ClassifyOptions,
    result: &mut ClassifyResult,
    spec: MeasureSpec<'_>,
    progress: &mut dyn FnMut(&str, usize, usize, usize),
) -> Tally {
    measure_series(
        backend, target, trigger, options, result, spec, progress, false,
    )
}

#[allow(clippy::too_many_arguments)]
fn measure_series<B: ProbeBackend>(
    backend: &mut B,
    target: &ProbeTarget,
    trigger: &Trigger,
    options: &ClassifyOptions,
    result: &mut ClassifyResult,
    spec: MeasureSpec<'_>,
    progress: &mut dyn FnMut(&str, usize, usize, usize),
    recheck: bool,
) -> Tally {
    let index = add_observation(result, spec.name, spec.cuts, spec.gap);
    if spec.name == "whole"
        && spec.cuts.is_empty()
        && let Some(seed) = &options.seed_whole
        && seed.input == seed_input(trigger, target)
        && seed.repeats == options.repeats
        && !seed.error.as_deref().is_some_and(is_dial_timeout_text)
    {
        let tally = Tally {
            pass: seed.pass,
            fail: seed.fail,
            errors: seed.errors,
            local_errors: 0,
            unproven: seed.unproven,
            unmarked: !seed.marked,
            error: seed.error.clone().map(ProbeError::Transport),
            ..Tally::default()
        };
        let observation = &mut result.trace[index];
        observation.pass = tally.pass;
        observation.fail = tally.fail;
        observation.error = seed.error.clone();
        let (note_probes, note_pass, note_fail) =
            r2o_progress_seen_args(true, spec.name, result.probes, tally.pass, tally.fail);
        progress(spec.name, note_probes, note_pass, note_fail);
        return tally;
    }

    let cached = options.run_checkpoint.as_ref().and_then(|checkpoint| {
        let checkpoint = checkpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let context = checkpoint.context.as_ref()?;
        if &context.target != target {
            return None;
        }
        let alternate = (trigger != &context.trigger).then_some(trigger);
        let profile_matches = context.profile == trigger_profile(trigger);
        let session_independent =
            spec.cuts.is_empty() && matches!(spec.name, "whole" | "whole-confirm");
        checkpoint.questions[..checkpoint.previous_questions]
            .iter()
            .find_map(|question| {
                let trigger_matches = question.alternate_trigger.as_ref() == alternate
                    || (question.session_independent && session_independent && profile_matches);
                (question.name == spec.name
                    && trigger_matches
                    && question.cuts == spec.cuts
                    && question.gap == spec.gap
                    && question.timeout == options.timeout
                    && question.repeats == options.repeats
                    && question.until_pass == spec.until_pass)
                    .then_some((question.pass, question.fail, question.raw_evidence))
            })
    });
    if let Some((pass, fail, raw_evidence)) = cached {
        result.trace[index].pass = pass;
        result.trace[index].fail = fail;
        result.checkpoint_raw_evidence |= raw_evidence;
        result.checkpoint_questions += 1;
        progress(spec.name, result.probes, 0, 0);
        return Tally {
            pass,
            fail,
            ..Tally::default()
        };
    }

    let mut tally = Tally::default();
    let raw_before = current_raw_dial_count();
    let failures_before = result.rst_rule_failures_since_start();
    let stop_on_mixed =
        options.stop_on_mixed_baseline && spec.name == "whole" && spec.cuts.is_empty();
    let (note_probes, note_pass, note_fail) =
        r2o_progress_seen_args(false, spec.name, result.probes, tally.pass, tally.fail);
    progress(spec.name, note_probes, note_pass, note_fail);
    for _ in 0..options.repeats {
        if stopped(options) || result.probes >= options.probe_limit {
            break;
        }
        result.probes += 1;
        let mut outcome = backend.probe_outcome(ProbeRequest {
            target,
            trigger,
            cuts: spec.cuts,
            gap: spec.gap,
            timeout: options.timeout,
            mark: options.mark,
            no_raw: options.no_raw,
            client_tcp_has_timestamps: options.client_tcp_has_timestamps,
            cancel: options.cancel.as_deref(),
        });
        let raw_timeout = match &outcome {
            Err(ProbeError::RawConnectTimeout { message, peer }) => Some((message.clone(), *peer)),
            _ => None,
        };
        let mut terminal_transport_failure = false;
        if let Some((message, peer)) = raw_timeout {
            let raw_index = add_observation(result, "transport:raw-connect", &[], Duration::ZERO);
            result.trace[raw_index].fail = 1;
            result.trace[raw_index].error = Some(message.clone());
            progress("transport:raw-connect", result.probes, 0, 1);

            if stopped(options) || result.probes >= options.probe_limit {
                terminal_transport_failure = true;
            } else {
                result.probes += 1;
                let control = backend.tcp_control_peer(
                    peer,
                    &target.tls_name,
                    options.timeout,
                    options.mark,
                    options.cancel.as_deref(),
                );
                let control_error = control
                    .as_ref()
                    .err()
                    .map(|error| error.message().to_owned());
                let control_pass = usize::from(control.is_ok());
                let control_fail = usize::from(control.is_err());
                let control_index =
                    add_observation(result, "transport:tcp-control", &[], Duration::ZERO);
                result.trace[control_index].pass = control_pass;
                result.trace[control_index].fail = control_fail;
                result.trace[control_index].error = control_error;
                progress(
                    "transport:tcp-control",
                    result.probes,
                    control_pass,
                    control_fail,
                );

                match control {
                    Err(error) => {
                        outcome = Err(error);
                        terminal_transport_failure = true;
                    }
                    Ok(()) if stopped(options) || result.probes >= options.probe_limit => {
                        terminal_transport_failure = true;
                    }
                    Ok(()) => {
                        let retry_target = ProbeTarget::new(peer.ip().to_string(), peer.port())
                            .with_tls_name(&target.tls_name);
                        result.probes += 1;
                        outcome = backend.probe_outcome(ProbeRequest {
                            target: &retry_target,
                            trigger,
                            cuts: spec.cuts,
                            gap: spec.gap,
                            timeout: options.timeout,
                            mark: options.mark,
                            no_raw: options.no_raw,
                            client_tcp_has_timestamps: options.client_tcp_has_timestamps,
                            cancel: options.cancel.as_deref(),
                        });
                        if let Err(ProbeError::RawConnectTimeout { message, .. }) = &outcome {
                            let retry_index = add_observation(
                                result,
                                "transport:raw-connect-retry",
                                &[],
                                Duration::ZERO,
                            );
                            result.trace[retry_index].fail = 1;
                            result.trace[retry_index].error = Some(message.clone());
                            progress("transport:raw-connect-retry", result.probes, 0, 1);
                            terminal_transport_failure = true;
                        }
                    }
                }
            }
        }

        if terminal_transport_failure {
            tally.errors += 1;
            if outcome
                .as_ref()
                .err()
                .is_some_and(ProbeError::is_local_failure)
            {
                tally.local_errors += 1;
            }
            if tally.error.is_none() {
                tally.error = outcome.err();
            }
            break;
        }

        if outcome.as_ref().is_ok_and(|outcome| outcome.is_unmarked()) {
            tally.unmarked = true;
        }
        match outcome {
            Ok(ProbeOutcome::Accepted | ProbeOutcome::AcceptedUnmarked) => {
                tally.pass += 1;
                if spec.until_pass {
                    progress(spec.name, result.probes, tally.pass, tally.fail);
                    break;
                }
            }
            Ok(ProbeOutcome::Rejected | ProbeOutcome::RejectedUnmarked) => tally.fail += 1,
            Ok(ProbeOutcome::Unproven | ProbeOutcome::UnprovenUnmarked) => {
                tally.fail += 1;
                tally.unproven += 1;
            }
            Err(error) => {
                tally.fail += 1;
                tally.errors += 1;
                if error.is_local_failure() {
                    tally.local_errors += 1;
                }
                if tally.error.is_none() {
                    tally.error = Some(error);
                }
            }
        }
        progress(spec.name, result.probes, tally.pass, tally.fail);
        // Свежее, заметное отторжение — единственный результат, который может подтвердить недавнюю
        // полную отрицательную серию. В противном случае сохраните этот ответ и завершите все три
        // элемента управления как обычно.
        if recheck
            && result.probes == 1
            && tally.fail == 1
            && tally.errors == 0
            && tally.unproven == 0
            && !tally.unmarked
            && failures_before == 0
            && result.rst_rule_failures_since_start() == 0
            && !stopped(options)
        {
            tally.rechecked = true;
            break;
        }
        if stop_on_mixed
            && tally.pass > 0
            && tally.fail > 0
            && tally.pass + tally.fail < options.repeats
            && tally.errors == 0
            && tally.unproven == 0
            && !tally.unmarked
            && failures_before == result.rst_rule_failures_since_start()
        {
            tally.mixed_early = true;
            break;
        }
    }
    let observation = &mut result.trace[index];
    observation.pass = tally.pass;
    observation.fail = tally.fail;
    observation.error = tally.error.as_ref().map(|error| error.message().to_owned());
    let completed = tally.pass + tally.fail == options.repeats || spec.until_pass && tally.pass > 0;
    if !completed && !stopped(options) && result.probes >= options.probe_limit {
        // Обязательная серия прервана лимитом проб: это не завершённый ответ и
        // не повод отбрасывать уже полученный осмысленный вердикт на границе N.
        result.probe_budget_exhausted = true;
    }
    if completed
        && tally.errors == 0
        && tally.unproven == 0
        && !tally.unmarked
        && failures_before == result.rst_rule_failures_since_start()
        && let Some(checkpoint) = &options.run_checkpoint
    {
        let mut checkpoint = checkpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(alternate) = checkpoint.alternate_trigger(target, trigger) {
            let bytes = spec.name.len()
                + std::mem::size_of_val(spec.cuts)
                + alternate.map_or(0, |input| input.name.len() + input.payload.len());
            if checkpoint.questions.len() < ClassifyCheckpoint::MAX_QUESTIONS
                && checkpoint.bytes + bytes <= ClassifyCheckpoint::MAX_BYTES
            {
                checkpoint.bytes += bytes;
                checkpoint.questions.push(CheckpointQuestion {
                    name: spec.name.to_owned(),
                    alternate_trigger: alternate.cloned(),
                    cuts: spec.cuts.to_vec(),
                    gap: spec.gap,
                    timeout: options.timeout,
                    repeats: options.repeats,
                    until_pass: spec.until_pass,
                    pass: tally.pass,
                    fail: tally.fail,
                    raw_evidence: current_raw_dial_count() > raw_before,
                    session_independent: spec.cuts.is_empty()
                        && matches!(spec.name, "whole" | "whole-confirm"),
                });
            }
        }
    }
    tally
}

/// Наш срок истёк, а не линия ответила.
pub fn dial_deadline_err(error: &str) -> bool {
    !error.is_empty() && error.starts_with("dial tcp ") && error.contains(": i/o timeout")
}

fn is_dial_timeout_text(error: &str) -> bool {
    dial_deadline_err(error)
}

/// Локальный отказ маршрута или ресурсов процесса: формулировка не должна
/// выглядеть как вердикт удалённой стороны.
fn local_failure_reason(error: &ProbeError) -> String {
    match error {
        ProbeError::NoRoute(message) => format!("нет локального маршрута до цели: {message}"),
        ProbeError::Local(message) => {
            format!("локальная ошибка при подключении к цели: {message}")
        }
        _ => format!(
            "локальная ошибка при подключении к цели: {}",
            error.message()
        ),
    }
}

fn append_reason(reason: &mut String, tail: &str) {
    reason.push_str(tail);
}

fn append_unplannable_reason(result: &mut ClassifyResult) {
    let Some(first) = result.unplannable.first() else {
        return;
    };
    if result.hit.is_none() {
        result.verdict = Verdict::Opaque;
        result.reason = format!(
            "поток пересобирается, но буфер травится: коробка глотает «{}», сервер выбрасывает",
            first.name
        );
    }
    let others = result
        .unplannable
        .iter()
        .skip(1)
        .map(|poison| format!("«{}»", poison.name))
        .collect::<Vec<_>>()
        .join(", ");
    append_reason(
        &mut result.reason,
        &format!(
            "; приём «{}» сработал, но планом не задаётся: {}{}{}",
            first.name,
            first.reason,
            if others.is_empty() {
                ""
            } else {
                "; также "
            },
            others
        ),
    );
}

/// Выполнить эталонное дерево TCP: базовую пробу, разрезание, сборку и поиск границы префикса.
pub fn run_with_backend<B: ProbeBackend>(
    address: &str,
    trigger: &Trigger,
    options: ClassifyOptions,
    backend: &mut B,
) -> ClassifyResult {
    run_with_backend_progress(address, trigger, options, backend, &mut |_, _, _, _| {})
}

/// Запустите классификатор, сообщая о каждом активном вопросе и завершенном тесте. Обратный вызов
/// выполняется на измерительном работнике, поэтому вызывающие абоненты могут публиковать прогресс в
/// реальном времени.
pub fn run_with_backend_progress<B: ProbeBackend>(
    address: &str,
    trigger: &Trigger,
    mut options: ClassifyOptions,
    backend: &mut B,
    progress: &mut dyn FnMut(&str, usize, usize, usize),
) -> ClassifyResult {
    crate::raw_probe::flush_pending_rst_releases();
    options = configured_options(options);
    let start = Instant::now();
    let mut result = ClassifyResult::new(address, options.repeats);

    let target = match parse_target(address) {
        Ok(target) => target.with_tls_name(trigger.sni()),
        Err(reason) => {
            result.reason = reason.to_owned();
            result.duration = start.elapsed();
            return result;
        }
    };
    if !options.allow_loopback
        && target
            .host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback() || address.is_unspecified())
    {
        result.verdict = Verdict::LocalAddress;
        result.reason =
            "цель указывает на localhost — мерить нечего, проверь как резолвится имя".into();
        result.duration = start.elapsed();
        return result;
    }
    if trigger.payload.len() < 2 {
        result.reason = "триггер короче двух байт — резать нечего".into();
        result.duration = start.elapsed();
        return result;
    }
    if stopped(&options) {
        finish_cancelled(&mut result, &options, start);
        return result;
    }

    if let Some(checkpoint) = &options.run_checkpoint {
        checkpoint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .start(&target, trigger, &options);
    }
    let mut base = measure_baseline(backend, &target, trigger, &options, &mut result, progress);
    if stopped(&options) {
        finish_cancelled(&mut result, &options, start);
        return result;
    }

    if options.full_detect_semantics
        && base.pass == 0
        && base.error.as_ref().is_some_and(ProbeError::is_dial_timeout)
    {
        let mut slow_options = options.clone();
        slow_options.timeout = options.timeout.saturating_mul(2);
        slow_options.seed_whole = None;
        base = measure_baseline(
            backend,
            &target,
            trigger,
            &slow_options,
            &mut result,
            progress,
        );
        if stopped(&options) {
            finish_cancelled(&mut result, &options, start);
            return result;
        }
    }

    if options.full_detect_semantics && base.pass == 0 && base.errors > 0 {
        if base.error.as_ref().is_some_and(ProbeError::is_dial_timeout) {
            result.verdict = Verdict::Flaky;
            result.reason = format!(
                "наш срок на подключение {} мс истёк — замер не состоялся: {}",
                options.timeout.as_millis(),
                base.error
                    .as_ref()
                    .expect("error count without error")
                    .message()
            );
        } else if base.local_errors == options.repeats {
            result.verdict = Verdict::LocalFailure;
            result.reason =
                local_failure_reason(base.error.as_ref().expect("error count without error"));
        } else {
            result.verdict = Verdict::Unreachable;
            result.reason = format!(
                "нет TCP до цели: {}",
                base.error
                    .as_ref()
                    .expect("error count without error")
                    .message()
            );
        }
        finish(&mut result, &options, start);
        return result;
    }
    if !options.full_detect_semantics && base.pass == 0 && base.errors == options.repeats {
        if base.local_errors == options.repeats {
            result.verdict = Verdict::LocalFailure;
            result.reason =
                local_failure_reason(base.error.as_ref().expect("error count without error"));
        } else {
            result.reason = format!(
                "нет TCP до цели: ни один из {} опытов не состоялся",
                options.repeats
            );
            result.verdict = Verdict::Unreachable;
        }
        finish(&mut result, &options, start);
        return result;
    }
    if base.pass == options.repeats {
        if options.confirm_clear {
            let mut confirm_options = options.clone();
            confirm_options.repeats = CLEAR_CONFIRM_REPEATS;
            confirm_options.seed_whole = None;
            let confirm = measure(
                backend,
                &target,
                trigger,
                &confirm_options,
                &mut result,
                MeasureSpec {
                    name: "whole-confirm",
                    cuts: &[],
                    gap: options.write_gap,
                    until_pass: false,
                },
                progress,
            );
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            if confirm.errors > 0 {
                result.verdict = Verdict::Flaky;
                result.reason = format!(
                    "подтверждение базы: {} из {} опытов не состоялись — ошибка транспорта, а не решение коробки",
                    confirm.errors, CLEAR_CONFIRM_REPEATS
                );
                finish(&mut result, &options, start);
                return result;
            }
            let total_pass = base.pass + confirm.pass;
            let total_repeats = options.repeats + CLEAR_CONFIRM_REPEATS;
            if total_pass != total_repeats {
                result.verdict = Verdict::Flaky;
                result.reason = format!(
                    "база не подтвердилась: итого {} из {} — ложный clear дороже честного flaky",
                    total_pass, total_repeats
                );
                finish(&mut result, &options, start);
                return result;
            }
            if base.unmarked || confirm.unmarked {
                result.verdict = Verdict::Inconclusive;
                result.reason = format!(
                    "триггер прошёл ({total_pass}/{total_repeats}), но без подтверждённой метки SO_MARK — clear не принимается"
                );
                finish(&mut result, &options, start);
                return result;
            }
        }
        if base.unmarked {
            result.verdict = Verdict::Inconclusive;
            result.reason =
                "триггер прошёл, но без подтверждённой метки SO_MARK — clear не принимается".into();
            finish(&mut result, &options, start);
            return result;
        }

        result.verdict = Verdict::Clear;
        // CLEAR
        // формулируется без оговорки reverse_note; её несёт только
        // отдельное дерево `core/verdict.c`, которого нет в detect-пути.
        result.reason = "триггер проходит как есть — обходить нечего".into();
        let sni = trigger.name.strip_prefix("tls:").unwrap_or("");
        if !sni.is_empty() {
            let remaining = options.probe_limit.saturating_sub(result.probes);
            if options.repeats.saturating_mul(2) > remaining {
                result.verdict = Verdict::Inconclusive;
                result.probe_budget_exhausted = true;
                result.reason =
                    "в бюджете проб нет места для полной проверки ответного направления".into();
                finish(&mut result, &options, start);
                return result;
            }
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            let response = probe_response_cancellable(
                &target.host,
                target.port,
                sni,
                ResponseOptions {
                    repeats: options.repeats,
                    timeout: options.timeout,
                    mark: options.mark,
                },
                options.cancel.as_deref(),
            );
            result.probes = result.probes.saturating_add(response.probes);
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            if response.verdict == ResponseVerdict::Blocked {
                result.verdict = Verdict::Response;
                result.reason = response.reason.clone();
            } else if matches!(
                response.verdict,
                ResponseVerdict::NotApplicable | ResponseVerdict::Flaky
            ) {
                append_reason(
                    &mut result.reason,
                    &format!(" (ответное направление: {})", response.reason),
                );
            }
            result.response = Some(response);
        } else if trigger.accept == Accept::ServerHello {
            append_reason(
                &mut result.reason,
                " (ответное направление не проверено: нет SNI)",
            );
        }
        finish(&mut result, &options, start);
        return result;
    }
    if base.pass > 0 {
        result.verdict = Verdict::Flaky;
        let observed = if base.mixed_early {
            base.pass + base.fail
        } else {
            options.repeats
        };
        result.reason = format!(
            "база не воспроизводится: {} прошло из {}",
            base.pass, observed
        );
        finish(&mut result, &options, start);
        return result;
    }

    let one = measure(
        backend,
        &target,
        trigger,
        &options,
        &mut result,
        MeasureSpec {
            name: "split",
            cuts: &[1],
            gap: options.write_gap,
            until_pass: false,
        },
        progress,
    );
    if stopped(&options) {
        finish_cancelled(&mut result, &options, start);
        return result;
    }
    if let Some(error) = &one.error {
        result.reason = format!("ошибка замера разреза: {}", error.message());
        finish(&mut result, &options, start);
        return result;
    }
    if one.pass == 0 {
        let mut control_ok = options.control.is_none();
        if let Some(control) = &options.control {
            let measured = measure(
                backend,
                &target,
                control,
                &options,
                &mut result,
                MeasureSpec {
                    name: "control",
                    cuts: &[],
                    gap: options.write_gap,
                    until_pass: options.full_detect_semantics,
                },
                progress,
            );
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            if !options.full_detect_semantics {
                if measured.errors > 0 {
                    result.verdict = Verdict::Flaky;
                    result.reason = format!(
                        "контроль другим именем: {} из {} опытов не состоялись — ошибка транспорта, а не решение коробки",
                        measured.errors, options.repeats
                    );
                    finish(&mut result, &options, start);
                    return result;
                }
                if measured.pass > 0 && measured.pass < options.repeats {
                    result.verdict = Verdict::Flaky;
                    result.reason = format!(
                        "контроль другим именем не воспроизводится: {} из {}",
                        measured.pass, options.repeats
                    );
                    finish(&mut result, &options, start);
                    return result;
                }
            }
            control_ok = if options.full_detect_semantics {
                measured.pass > 0
            } else {
                measured.pass == options.repeats
            };
            if !options.full_detect_semantics && control_ok && base.unproven + one.unproven > 0 {
                result.verdict = Verdict::Inconclusive;
                result.reason = format!(
                    "на триггер ответили не доказательством прохода ({} опытов из {}): алерт инжектируют и коробки, и серверы — вердикта нет",
                    base.unproven + one.unproven,
                    options.repeats * 2
                );
                finish(&mut result, &options, start);
                return result;
            }
            if !options.full_detect_semantics && !control_ok && measured.unproven > 0 {
                result.verdict = Verdict::Inconclusive;
                result.reason = format!(
                    "контроль другим именем ответил не записью TLS ({} из {}) — это не проход и не молчание; вердикта нет",
                    measured.unproven, options.repeats
                );
                finish(&mut result, &options, start);
                return result;
            }
        }
        if !control_ok {
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            let index = add_observation(&mut result, "neutral-ack", &[], Duration::ZERO);
            let mut observed = true;
            progress("neutral-ack", result.probes, 0, 0);
            for _ in 0..options.repeats {
                if stopped(&options) || result.probes >= options.probe_limit {
                    observed = false;
                    break;
                }
                match backend.neutral_ack(
                    &target,
                    options.timeout,
                    options.mark,
                    options.cancel.as_deref(),
                ) {
                    Ok(true) => {
                        result.probes += 1;
                        result.trace[index].pass += 1;
                        progress(
                            "neutral-ack",
                            result.probes,
                            result.trace[index].pass,
                            result.trace[index].fail,
                        );
                        break;
                    }
                    Ok(false) => {
                        result.probes += 1;
                        result.trace[index].fail += 1;
                    }
                    Err(error) => {
                        result.trace[index].error = Some(error.message().to_owned());
                        if !error.is_unsupported() {
                            result.probes += 1;
                            result.trace[index].fail += 1;
                        }
                        observed = false;
                        break;
                    }
                }
                progress(
                    "neutral-ack",
                    result.probes,
                    result.trace[index].pass,
                    result.trace[index].fail,
                );
            }
            if stopped(&options) {
                finish_cancelled(&mut result, &options, start);
                return result;
            }
            let neutral_ack_passed = observed && result.trace[index].pass > 0;
            let ack = &result.trace[index];
            if observed && ack.pass == 0 && ack.fail == options.repeats {
                result.verdict = Verdict::Address;
                result.reason = format!(
                    "рукопожатие проходит, но сервер не подтвердил ни одного нейтрального байта (0 из {}): данные к адресу режутся целиком, содержимое ни при чём — обходить содержимым нечего",
                    options.repeats
                );
                finish(&mut result, &options, start);
                return result;
            }
            // Нейтральный байт подтверждён, но контрольное имя молчит. Это
            // может быть как блокировка содержимого, так и фильтр ответа:
            // отличаем по ACK настоящего ClientHello. Проба не завершает
            // handshake и не добавляет TLS-ответ, поэтому подтверждённый ACK
            // при молчащем ответе — именно `Response`, а не `Inconclusive`.
            if neutral_ack_passed
                && result.probes < options.probe_limit
                && !trigger.payload.is_empty()
            {
                let parsed = r2o_core::tls::parse(&trigger.payload);
                if parsed.is_client_hello && parsed.record_end == Some(trigger.payload.len()) {
                    let hello_index =
                        add_observation(&mut result, "hello-ack", &[], Duration::ZERO);
                    progress("hello-ack", result.probes, 0, 0);
                    match backend.client_hello_ack(
                        &target,
                        &trigger.payload,
                        options.timeout,
                        options.mark,
                        options.cancel.as_deref(),
                    ) {
                        Ok(ClientHelloAck::Acked) => {
                            result.probes += 1;
                            result.trace[hello_index].pass += 1;
                            progress("hello-ack", result.probes, 1, 0);
                            result.verdict = Verdict::Response;
                            result.reason = "сервер подтвердил ClientHello, но ответ TLS не пришёл: это фильтр ответа или адреса, а не запроса — разрез приветствия не поможет".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::Replied) => {
                            result.probes += 1;
                            result.trace[hello_index].pass += 1;
                            progress("hello-ack", result.probes, 1, 0);
                            result.verdict = Verdict::Clear;
                            result.reason = "полный ClientHello получил корректное начало TLS-рукопожатия — прямой путь работает, обход не нужен".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::TlsAlert) => {
                            result.probes += 1;
                            result.trace[hello_index].fail += 1;
                            progress("hello-ack", result.probes, 0, 1);
                            result.verdict = Verdict::Inconclusive;
                            result.reason = "сервер прислал TLS alert в ответ на ClientHello: ошибка TLS сама по себе не доказывает вмешательство провайдера и не подтверждает прямой путь".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::OtherProtocol) => {
                            result.probes += 1;
                            result.trace[hello_index].fail += 1;
                            progress("hello-ack", result.probes, 0, 1);
                            result.verdict = Verdict::Inconclusive;
                            result.reason = "ответ на ClientHello не является TLS-записью (другой протокол): это не подтверждает прямой TLS и не даёт окончательный Clear".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::Incomplete) => {
                            result.probes += 1;
                            result.trace[hello_index].fail += 1;
                            progress("hello-ack", result.probes, 0, 1);
                            result.verdict = Verdict::Inconclusive;
                            result.reason = "получен только частичный заголовок ответа на ClientHello: прямое TLS-рукопожатие не подтверждено".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::Closed) => {
                            result.probes += 1;
                            result.trace[hello_index].fail += 1;
                            progress("hello-ack", result.probes, 0, 1);
                            result.verdict = Verdict::Inconclusive;
                            result.reason = "сервер закрыл соединение после ClientHello вместо чистого ACK: это не доказательство фильтра ответа".into();
                            finish(&mut result, &options, start);
                            return result;
                        }
                        Ok(ClientHelloAck::NotAcked) => {
                            result.probes += 1;
                            result.trace[hello_index].fail += 1;
                            progress("hello-ack", result.probes, 0, 1);
                        }
                        Err(error) => {
                            result.trace[hello_index].error = Some(error.message().to_owned());
                            if !error.is_unsupported() {
                                result.probes += 1;
                                result.trace[hello_index].fail += 1;
                            }
                        }
                    }
                }
            }
        }

        if stopped(&options) {
            finish_cancelled(&mut result, &options, start);
            return result;
        }
        let raw_available = !options.no_raw && backend.raw_supported();
        result.raw_usable = raw_available;
        if result.raw_usable {
            match backend.sweep_poisons_with_progress(
                &target,
                trigger,
                &options,
                &mut result,
                progress,
            ) {
                Ok(Some(hit)) => {
                    result.verdict = Verdict::Poisonable;
                    result.boundary = Some(0);
                    result.strategy = Some(hit.strategy.clone());
                    result.reason = format!(
                        "поток пересобирается, но буфер травится: коробка глотает «{}», сервер выбрасывает",
                        hit.name
                    );
                    let gap_ms = hit.gap_ms;
                    result.hit = Some(hit);
                    note_gap_loss(&mut result, gap_ms);
                    append_unplannable_reason(&mut result);
                    finish(&mut result, &options, start);
                    return result;
                }
                Ok(None) => {}
                Err(error) => {
                    result.raw_usable = false;
                    // `raw_probe::sweep_poisons` уже положил наблюдение
                    // самопроверки с точным числом pass/fail. Не дублируем
                    // его; сторонние backend'ы обязаны получить запись.
                    if !result
                        .trace
                        .last()
                        .is_some_and(|observation| observation.probe == "raw-selftest")
                    {
                        result.trace.push(Observation {
                            probe: "raw-selftest".into(),
                            cuts: Vec::new(),
                            delay: Duration::ZERO,
                            pass: 0,
                            fail: 1,
                            error: Some(error.message().to_owned()),
                        });
                    }
                }
            }
        }
        if result.stopped || stopped(&options) {
            finish_cancelled(&mut result, &options, start);
            return result;
        }
        if !result.unplannable.is_empty() {
            append_unplannable_reason(&mut result);
            finish(&mut result, &options, start);
            return result;
        }
        if !control_ok {
            if options.control_vouched {
                result.verdict = Verdict::Address;
                result.reason = "молчит и контроль на имени, за которое ручается оператор, и ни одна гипотеза не сработала — похоже на блок по адресу".into();
            } else {
                result.verdict = Verdict::Inconclusive;
                result.reason = "контроль не ответил и отравить не удалось: базы нет, отличить блок по адресу от нехватки гипотез нельзя".into();
            }
            finish(&mut result, &options, start);
            return result;
        }
        result.verdict = Verdict::Opaque;
        result.reason = if !result.raw_usable {
            if raw_available {
                // С `r2o_classify_run` (`detect/classify.c:1374-1378`):
                // провал самопроверки называется теми же словами и не
                // выдаёт отрицательный вывод за измеренный.
                "разрез не помогает, контроль проходит; сырые зонды НЕ РАБОТАЮТ (самопроверка не прошла) — про отравление вывода нет".into()
            } else {
                "разрез не помогает, а контроль проходит: решение по содержимому, поток пересобирается — сырые зонды выключены или недоступны".into()
            }
        } else {
            "разрез не помогает, контроль проходит, отравить буфер не удалось — содержимое важно, но чем брать, зондами не нашли".into()
        };
        finish(&mut result, &options, start);
        return result;
    }
    if one.pass != options.repeats {
        result.verdict = Verdict::Flaky;
        result.reason = format!(
            "разрез pos=1 не воспроизводится: {} из {}",
            one.pass, options.repeats
        );
        finish(&mut result, &options, start);
        return result;
    }

    let long = measure(
        backend,
        &target,
        trigger,
        &options,
        &mut result,
        MeasureSpec {
            name: "split-long",
            cuts: &[1],
            gap: options.long_gap,
            until_pass: false,
        },
        progress,
    );
    if stopped(&options) {
        finish_cancelled(&mut result, &options, start);
        return result;
    }
    if let Some(error) = &long.error {
        result.reason = format!("ошибка замера разреза: {}", error.message());
        finish(&mut result, &options, start);
        return result;
    }
    let reassembles = long.pass == 0;
    result.reassembles = Some(reassembles);

    let mut hi = trigger.payload.len() - 1;
    let last = measure(
        backend,
        &target,
        trigger,
        &options,
        &mut result,
        MeasureSpec {
            name: "split",
            cuts: &[hi],
            gap: options.write_gap,
            until_pass: false,
        },
        progress,
    );
    if stopped(&options) {
        finish_cancelled(&mut result, &options, start);
        return result;
    }
    if let Some(error) = &last.error {
        result.reason = format!("ошибка замера разреза: {}", error.message());
        finish(&mut result, &options, start);
        return result;
    }
    if last.pass == options.repeats {
        result.verdict = Verdict::WholePacket;
        result.reason = "проходит любой разрез — матчер требует пакет целиком".into();
        result.split_pos = Some(1);
        result.strategy = Some(strategy_for(1));
        finish(&mut result, &options, start);
        return result;
    }

    let mut lo = 1;
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        let measured = measure(
            backend,
            &target,
            trigger,
            &options,
            &mut result,
            MeasureSpec {
                name: "split",
                cuts: &[mid],
                gap: options.write_gap,
                until_pass: false,
            },
            progress,
        );
        if stopped(&options) {
            finish_cancelled(&mut result, &options, start);
            return result;
        }
        if let Some(error) = &measured.error {
            result.reason = format!("ошибка замера разреза: {}", error.message());
            finish(&mut result, &options, start);
            return result;
        }
        if measured.pass == options.repeats {
            lo = mid;
        } else if measured.pass == 0 {
            hi = mid;
        } else {
            result.verdict = Verdict::Flaky;
            result.reason = format!(
                "разрез pos={mid} не воспроизводится: {} из {}",
                measured.pass, options.repeats
            );
            finish(&mut result, &options, start);
            return result;
        }
    }

    result.verdict = Verdict::Prefix;
    result.boundary = Some(hi);
    result.split_pos = Some(1);
    result.strategy = Some(strategy_for(1));
    // `pause_note` принадлежит core-дереву (`core/verdict.c:74-80`); detect
    // `r2o_classify_run` (`detect/classify.c:1434-1437`) этой оговорки не
    // печатает. Выбор семантики определяется `full_detect_semantics`.
    result.reason = if options.full_detect_semantics {
        format!("префиксный матчер: сигнатура кончается на байте {hi}, разрез левее её ломает")
    } else {
        format!(
            "префиксный матчер: сигнатура кончается на байте {hi}, разрез левее её ломает; {}",
            pause_note(options.write_gap.as_micros().min(u128::from(u32::MAX)) as u32)
        )
    };
    if reassembles {
        result.reason.push_str(&format!(
            "; при паузе {}ms блок возвращается — у коробки есть буфер пересборки",
            options.long_gap.as_millis()
        ));
    }
    finish(&mut result, &options, start);
    result
}

/// Задавайте только триггерный вопрос донора, чтобы можно было опробовать подтвержденные планы
/// каталога до полного классификатора. Полный результат может засеять этот более поздний
/// классификатор без повторения тех же самых тестов.
pub fn run_base_with_backend_progress<B: ProbeBackend>(
    address: &str,
    trigger: &Trigger,
    mut options: ClassifyOptions,
    backend: &mut B,
    progress: &mut dyn FnMut(&str, usize, usize, usize),
) -> BaseProbe {
    crate::raw_probe::flush_pending_rst_releases();
    options = configured_options(options);
    let previous = options.seed_whole.take();
    options.run_checkpoint = None;
    let target = match parse_target(address) {
        Ok(target) => target.with_tls_name(trigger.sni()),
        Err(_) => return BaseProbe::default(),
    };
    if !options.allow_loopback
        && target
            .host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback() || address.is_unspecified())
        || trigger.payload.len() < 2
    {
        return BaseProbe::default();
    }
    let mut result = ClassifyResult::new(address, options.repeats);
    let previous = previous.filter(|seed| {
        seed.all_rejected()
            && seed.repeats == options.repeats
            && seed.input == seed_input(trigger, &target)
    });
    let base = measure_series(
        backend,
        &target,
        trigger,
        &options,
        &mut result,
        MeasureSpec::whole(&options),
        progress,
        previous.is_some(),
    );
    if base.rechecked {
        return BaseProbe {
            seed_whole: previous,
            blocked: true,
            probes: result.probes,
        };
    }
    let complete = base.pass.saturating_add(base.fail) >= options.repeats
        && !base.error.as_ref().is_some_and(ProbeError::is_dial_timeout);
    let seed_whole = complete.then(|| SeedWhole {
        input: seed_input(trigger, &target),
        repeats: options.repeats,
        pass: base.pass,
        fail: base.fail,
        errors: base.errors,
        unproven: base.unproven,
        marked: !base.unmarked,
        error: base.error.as_ref().map(|error| error.message().to_owned()),
    });
    BaseProbe {
        blocked: seed_whole
            .as_ref()
            .is_some_and(|seed| seed.pass == 0 && seed.fail == seed.repeats && seed.errors == 0),
        seed_whole,
        probes: result.probes,
    }
}

fn configured_options(mut options: ClassifyOptions) -> ClassifyOptions {
    if options.repeats == 0 {
        options.repeats = 3;
    }
    if options.timeout.is_zero() {
        options.timeout = Duration::from_secs(6);
    }
    if options.write_gap.is_zero() {
        options.write_gap = Duration::from_millis(60);
    }
    if options.long_gap.is_zero() {
        options.long_gap = Duration::from_millis(700);
    }
    options
}

impl MeasureSpec<'static> {
    fn whole(options: &ClassifyOptions) -> Self {
        Self {
            name: "whole",
            cuts: &[],
            gap: options.write_gap,
            until_pass: false,
        }
    }
}

fn measure_baseline<B: ProbeBackend>(
    backend: &mut B,
    target: &ProbeTarget,
    trigger: &Trigger,
    options: &ClassifyOptions,
    result: &mut ClassifyResult,
    progress: &mut dyn FnMut(&str, usize, usize, usize),
) -> Tally {
    measure(
        backend,
        target,
        trigger,
        options,
        result,
        MeasureSpec::whole(options),
        progress,
    )
}

/// Запустить классификатор через помеченные TCP-сокеты узла.
pub fn run(address: &str, trigger: &Trigger, options: ClassifyOptions) -> ClassifyResult {
    run_with_backend(address, trigger, options, &mut TcpProbeBackend)
}

/// C `pause_note` (`core/verdict.c:74-80`): оговорка к выводу о разрезе —
/// на какой паузе между кусками он снят. C-буфер 96 байт вмещает самый
/// длинный текст с `u32::MAX` (76 байт), поэтому обрезка не нужна.
pub fn pause_note(gap_us: u32) -> String {
    if gap_us == 0 {
        "замерено без пауз между кусками".into()
    } else {
        format!("замерено с паузой {gap_us} мкс между кусками")
    }
}

fn strategy_for(pos: usize) -> String {
    format!("--lua-desync=multisplit:payload=unknown:dir=out:pos={pos}")
}

fn prop_majority(pass: usize, repeats: usize) -> bool {
    repeats > 0 && pass.saturating_mul(2) > repeats
}

fn truncate_utf8_label(label: &str, max: usize) -> &str {
    if label.len() <= max {
        return label;
    }
    let mut end = max;
    while end > 0 && !label.is_char_boundary(end) {
        end -= 1;
    }
    &label[..end]
}

/// C `trace_questions` (`detect/bridge.c:284-309`): только наблюдения
/// «свойство:*», ярлык до 63 байт по границе UTF-8, sent/answered ≤255,
/// исход UNKNOWN при локальной ошибке, иначе большинство повторов.
fn trace_questions(result: &ClassifyResult) -> Vec<QuestionTrace> {
    let mut out = Vec::new();
    for observation in &result.trace {
        if out.len() >= QTRACE_MAX {
            break;
        }
        let Some(label) = observation.probe.strip_prefix("свойство:") else {
            continue;
        };
        let sent = observation.pass.saturating_add(observation.fail).min(255) as u8;
        let answered = observation.pass.min(255) as u8;
        let outcome = if observation
            .error
            .as_deref()
            .is_some_and(|error| !error.is_empty())
        {
            QuestionOutcome::Unknown
        } else if prop_majority(observation.pass, result.repeats) {
            QuestionOutcome::Yes
        } else {
            QuestionOutcome::No
        };
        out.push(QuestionTrace {
            label: truncate_utf8_label(label, 63).to_owned(),
            sent,
            answered,
            outcome,
        });
    }
    out
}

const NOTES_MAX: usize = 8;
const NOTE_LEN: usize = 256;

/// Не больше `R2O_NOTES_MAX` заметок, каждая усечена до 255
/// байт (в C — `vsnprintf` в `char[256]`).
fn push_note(result: &mut ClassifyResult, text: String) {
    if result.notes.len() >= NOTES_MAX {
        return;
    }
    if text.len() < NOTE_LEN {
        result.notes.push(text);
        return;
    }
    let mut end = NOTE_LEN - 1;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    result.notes.push(text[..end].to_owned());
}

/// C `note_gap_loss` (`detect/classify.c:238-247`): честно сказать, что
/// движок не умеет паузу между копиями фальшивки.
fn note_gap_loss(result: &mut ClassifyResult, gap_ms: i32) {
    if gap_ms <= 0 {
        return;
    }
    push_note(
        result,
        format!(
            "приём сработал с паузой {gap_ms} мс между копиями фальшивки, а движок паузу выразить не умеет: в строке копии идут вплотную. Если обход не встанет — дело может быть именно в этом"
        ),
    );
}

/// C `cross_check_tls12` (`detect/classify.c:1084-1092`): режим ещё не
/// перенесён, поэтому результат обязан остаться «не проверено».
fn cross_check_tls12(result: &mut ClassifyResult, options: &ClassifyOptions, _poison_name: &str) {
    if !options.cross_check_tls12 {
        return;
    }
    result.covers_tls12 = TriState::Unset;
    push_note(
        result,
        "покрытие старого приветствия TLS 1.2 НЕ ПРОВЕРЕНО: режим ещё не перенесён".into(),
    );
}

/// C `probes_word` (`core/sched.c:5191-5201`): русское склонение после числа.
pub fn probes_word(n: usize) -> &'static str {
    let t = n % 100;
    if (11..=14).contains(&t) {
        return "опытов";
    }
    match n % 10 {
        1 => "опыт",
        2..=4 => "опыта",
        _ => "опытов",
    }
}

fn finish(result: &mut ClassifyResult, options: &ClassifyOptions, start: Instant) {
    result.qtrace = trace_questions(result);
    cross_check_tls12(result, options, "");
    result.stopped = stopped(options);
    result.props.reassembles = match result.reassembles {
        Some(true) => TriState::True,
        Some(false) => TriState::False,
        None => TriState::Unset,
    };
    result.raw_dials = current_raw_dial_count().saturating_sub(result.raw_dial_base);
    result.duration = start.elapsed();
    result.rst_rule_failures = usize::try_from(
        crate::raw_probe::rst_rule_failure_count().saturating_sub(result.rst_rule_failure_base),
    )
    .unwrap_or(usize::MAX);
}

/// C `classify_cancelled` (`core/verdict.c:96-102`): причина отмены.
const R2O_CLASSIFY_CANCELLED_REASON: &str =
    "профильный замер отменён: пришёл снимок приветствия клиента";

fn finish_cancelled(result: &mut ClassifyResult, options: &ClassifyOptions, start: Instant) {
    result.verdict = Verdict::Inconclusive;
    result.reason = R2O_CLASSIFY_CANCELLED_REASON.to_owned();
    finish(result, options, start);
}

fn current_raw_dial_count() -> u64 {
    #[cfg(target_os = "linux")]
    {
        crate::raw_probe::raw_dial_count()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(test)]
mod raw_connect_fallback_tests {
    use super::{
        ClassifyOptions, ClassifyResult, MeasureSpec, ProbeBackend, ProbeError, ProbeOutcome,
        ProbeRequest, ProbeTarget, Tally, Trigger, Verdict, measure,
    };
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    struct ScriptedBackend {
        outcomes: VecDeque<Result<ProbeOutcome, ProbeError>>,
        control_results: VecDeque<Result<(), ProbeError>>,
        targets: Vec<(String, u16)>,
        controls: Vec<(SocketAddr, Duration, Option<u32>)>,
        cancel_after: Option<(Arc<AtomicBool>, usize)>,
    }

    #[test]
    fn resumed_classifier_reuses_completed_question_only_for_the_same_context() {
        let (mut backend, _, trigger, mut options, _) = fixture(
            &[
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
            ],
            &[],
        );
        let cancel = Arc::new(AtomicBool::new(false));
        options.cancel = Some(Arc::clone(&cancel));
        options.confirm_clear = false;
        options.run_checkpoint = Some(Arc::new(std::sync::Mutex::new(Default::default())));
        let endpoint = "192.0.2.20:443";
        let yielded = super::run_with_backend_progress(
            endpoint,
            &trigger,
            options.clone(),
            &mut backend,
            &mut |question, _, pass, _| {
                if question == "whole" && pass == 1 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(yielded.stopped);
        assert_eq!(yielded.probes, 1);

        cancel.store(false, Ordering::Relaxed);
        let resumed = super::run_with_backend(endpoint, &trigger, options.clone(), &mut backend);
        assert_eq!(resumed.verdict, Verdict::Clear);
        assert_eq!(resumed.probes, 0);
        assert_eq!(resumed.checkpoint_questions, 1);

        options.mark = Some(0x2e);
        let changed = super::run_with_backend(endpoint, &trigger, options, &mut backend);
        assert_eq!(changed.verdict, Verdict::Clear);
        assert_eq!(changed.probes, 1);
        assert_eq!(changed.checkpoint_questions, 0);
    }

    #[test]
    fn checkpoint_reuses_only_session_independent_questions_for_same_profile() {
        use super::{
            ClassifyCheckpoint, ClassifyOptions, ClassifyResult, MeasureSpec, ProbeOutcome,
            Trigger, measure,
        };
        let target = super::parse_target("192.0.2.30:443").unwrap();
        let first = crate::hello::modern_client_hello("profile.example").unwrap();
        let mut second = first.clone();
        for byte in &mut second[11..43] {
            *byte ^= 0x5a;
        }
        let trigger_a = Trigger::tls_client_hello("profile.example", &first).unwrap();
        let trigger_b = Trigger::tls_client_hello("profile.example", &second).unwrap();
        let changed = crate::hello::modern_client_hello("other.example").unwrap();
        let trigger_c = Trigger::tls_client_hello("other.example", &changed).unwrap();

        let checkpoint = std::sync::Arc::new(std::sync::Mutex::new(ClassifyCheckpoint::default()));
        let mut options = ClassifyOptions {
            repeats: 1,
            ..ClassifyOptions::default()
        };
        options.run_checkpoint = Some(std::sync::Arc::clone(&checkpoint));

        let whole = MeasureSpec {
            name: "whole",
            cuts: &[],
            gap: Duration::ZERO,
            until_pass: false,
        };
        let mut backend = ScriptedBackend {
            outcomes: [Ok(ProbeOutcome::Accepted)].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let mut result = ClassifyResult::new("192.0.2.30:443", 1);
        checkpoint
            .lock()
            .unwrap()
            .start(&target, &trigger_a, &options);
        let tally = measure(
            &mut backend,
            &target,
            &trigger_a,
            &options,
            &mut result,
            whole,
            &mut |_, _, _, _| {},
        );
        assert_eq!(tally.pass, 1);
        assert_eq!(result.checkpoint_questions, 0);

        // Тот же стабильный профиль с другими случайными байтами ClientHello
        // переиспользует независимый от сеанса ответ whole.
        let mut backend = ScriptedBackend {
            outcomes: VecDeque::new(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let mut result = ClassifyResult::new("192.0.2.30:443", 1);
        checkpoint
            .lock()
            .unwrap()
            .start(&target, &trigger_b, &options);
        let tally = measure(
            &mut backend,
            &target,
            &trigger_b,
            &options,
            &mut result,
            whole,
            &mut |_, _, _, _| {},
        );
        assert_eq!(tally.pass, 1);
        assert_eq!(result.probes, 0);
        assert_eq!(result.checkpoint_questions, 1);
        assert!(backend.targets.is_empty());

        // Другое имя меняет профиль и сбрасывает совместимый чекпоинт.
        let mut backend = ScriptedBackend {
            outcomes: [Ok(ProbeOutcome::Rejected)].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let mut result = ClassifyResult::new("192.0.2.30:443", 1);
        checkpoint
            .lock()
            .unwrap()
            .start(&target, &trigger_c, &options);
        let tally = measure(
            &mut backend,
            &target,
            &trigger_c,
            &options,
            &mut result,
            whole,
            &mut |_, _, _, _| {},
        );
        assert_eq!(tally.fail, 1);
        assert_eq!(result.probes, 1);
        assert_eq!(result.checkpoint_questions, 0);

        // Разрез зависит от конкретных байтов конкретного приветствия и не
        // переиспользуется даже при совпадении стабильного профиля.
        let split = MeasureSpec {
            name: "split",
            cuts: &[2],
            gap: Duration::ZERO,
            until_pass: false,
        };
        let checkpoint = std::sync::Arc::new(std::sync::Mutex::new(ClassifyCheckpoint::default()));
        let options = ClassifyOptions {
            repeats: 1,
            run_checkpoint: Some(std::sync::Arc::clone(&checkpoint)),
            ..ClassifyOptions::default()
        };
        let mut backend = ScriptedBackend {
            outcomes: [Ok(ProbeOutcome::Accepted)].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let mut result = ClassifyResult::new("192.0.2.30:443", 1);
        checkpoint
            .lock()
            .unwrap()
            .start(&target, &trigger_a, &options);
        let _ = measure(
            &mut backend,
            &target,
            &trigger_a,
            &options,
            &mut result,
            split,
            &mut |_, _, _, _| {},
        );
        assert_eq!(result.probes, 1);
        let mut backend = ScriptedBackend {
            outcomes: [Ok(ProbeOutcome::Accepted)].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let mut result = ClassifyResult::new("192.0.2.30:443", 1);
        checkpoint
            .lock()
            .unwrap()
            .start(&target, &trigger_b, &options);
        let tally = measure(
            &mut backend,
            &target,
            &trigger_b,
            &options,
            &mut result,
            split,
            &mut |_, _, _, _| {},
        );
        assert_eq!(tally.pass, 1);
        assert_eq!(result.probes, 1);
        assert_eq!(result.checkpoint_questions, 0);
    }

    #[test]
    fn rejected_whole_seed_reuses_same_tls_profile_but_not_changed_name_or_raw_trigger() {
        use super::{ClassifyOptions, ProbeOutcome, Trigger};
        let first = crate::hello::modern_client_hello("seed.example").unwrap();
        let mut second = first.clone();
        for byte in &mut second[11..43] {
            *byte ^= 0x3c;
        }
        let trigger_a = Trigger::tls_client_hello("seed.example", &first).unwrap();
        let trigger_b = Trigger::tls_client_hello("seed.example", &second).unwrap();
        let other = crate::hello::modern_client_hello("other.example").unwrap();
        let trigger_c = Trigger::tls_client_hello("other.example", &other).unwrap();
        let raw_a = Trigger {
            name: "raw".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let raw_b = Trigger {
            name: "raw".into(),
            payload: b"ABCE".to_vec(),
            accept: super::Accept::Any,
        };
        let run = |trigger: &Trigger, seed: Option<super::SeedWhole>, n: usize| {
            let (mut backend, ..) = fixture(&vec![Ok(ProbeOutcome::Rejected); n], &[]);
            let mut options = ClassifyOptions {
                repeats: 3,
                full_detect_semantics: false,
                seed_whole: seed,
                ..ClassifyOptions::default()
            };
            options.cancel = None;
            let base = super::run_base_with_backend_progress(
                "192.0.2.31:443",
                trigger,
                options,
                &mut backend,
                &mut |_, _, _, _| {},
            );
            (base, backend.targets.len())
        };
        let fresh = run(&trigger_a, None, 3);
        assert!(fresh.0.blocked);
        let seed = fresh.0.seed_whole.unwrap();
        let warm = run(&trigger_b, Some(seed.clone()), 1);
        assert_eq!(warm.0.probes, 1);
        assert!(warm.0.blocked);
        let changed = run(&trigger_c, Some(seed.clone()), 3);
        assert_eq!(changed.0.probes, 3);
        assert!(changed.0.blocked);
        let raw_fresh = run(&raw_a, None, 3);
        let raw_seed = raw_fresh.0.seed_whole.unwrap();
        let raw_changed = run(&raw_b, Some(raw_seed), 3);
        assert_eq!(raw_changed.0.probes, 3);
    }

    #[test]
    fn checkpoint_excludes_incomplete_unmarked_and_local_error_results() {
        let address = "192.0.2.20:443";
        let target = super::parse_target(address).unwrap();
        for (outcome, repeats) in [
            (Ok(ProbeOutcome::Accepted), 2),
            (Ok(ProbeOutcome::Unproven), 1),
            (Ok(ProbeOutcome::RejectedUnmarked), 1),
            (
                Err(ProbeError::Unsupported("local raw setup failed".into())),
                1,
            ),
        ] {
            let (mut backend, _, trigger, mut options, mut result) = fixture(&[outcome], &[]);
            options.repeats = repeats;
            let cancel = Arc::new(AtomicBool::new(false));
            options.cancel = Some(Arc::clone(&cancel));
            backend.cancel_after = Some((cancel, 1));
            let checkpoint = Arc::new(std::sync::Mutex::new(super::ClassifyCheckpoint::default()));
            checkpoint
                .lock()
                .unwrap()
                .start(&target, &trigger, &options);
            options.run_checkpoint = Some(Arc::clone(&checkpoint));
            run_measure_with_progress(
                &mut backend,
                &target,
                &trigger,
                &options,
                &mut result,
                &mut |_, _, _, _| {},
            );
            assert_eq!(result.probes, 1);
            assert!(checkpoint.lock().unwrap().questions.is_empty());
        }
    }

    impl ProbeBackend for ScriptedBackend {
        fn probe(&mut self, request: ProbeRequest<'_>) -> Result<bool, ProbeError> {
            self.probe_outcome(request).map(ProbeOutcome::is_accepted)
        }

        fn probe_outcome(&mut self, request: ProbeRequest<'_>) -> Result<ProbeOutcome, ProbeError> {
            self.targets
                .push((request.target.host.clone(), request.target.port));
            if let Some((cancel, after)) = &self.cancel_after
                && self.targets.len() == *after
            {
                cancel.store(true, Ordering::Relaxed);
            }
            self.outcomes.pop_front().expect("scripted probe result")
        }

        fn tcp_control_peer(
            &mut self,
            peer: SocketAddr,
            _: &str,
            timeout: Duration,
            mark: Option<u32>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), ProbeError> {
            self.controls.push((peer, timeout, mark));
            self.control_results.pop_front().unwrap_or(Ok(()))
        }
    }

    fn fixture(
        outcomes: &[Result<ProbeOutcome, ProbeError>],
        control_results: &[Result<(), ProbeError>],
    ) -> (
        ScriptedBackend,
        ProbeTarget,
        Trigger,
        ClassifyOptions,
        ClassifyResult,
    ) {
        let target = ProbeTarget::new("split.example".into(), 443);
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 1,
            timeout: Duration::from_millis(600),
            mark: Some(0x2d),
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };
        let result = ClassifyResult::new("split.example:443", 1);
        (
            ScriptedBackend {
                outcomes: outcomes.iter().cloned().collect(),
                control_results: control_results.iter().cloned().collect(),
                targets: Vec::new(),
                controls: Vec::new(),
                cancel_after: None,
            },
            target,
            trigger,
            options,
            result,
        )
    }

    fn raw_timeout(peer: SocketAddr) -> Result<ProbeOutcome, ProbeError> {
        Err(ProbeError::RawConnectTimeout {
            message: "classify: SYN-ACK не пришёл".into(),
            peer,
        })
    }

    #[test]
    fn loopback_and_unspecified_targets_are_local_address() {
        for address in ["127.0.0.1:443", "0.0.0.0:443"] {
            let (mut backend, _, trigger, mut options, _) = fixture(&[], &[]);
            options.allow_loopback = false;
            let result = super::run_with_backend(address, &trigger, options, &mut backend);
            assert_eq!(result.verdict, Verdict::LocalAddress, "{address}");
            assert_eq!(result.probes, 0, "{address}");
            assert!(result.reason.contains("localhost"), "{address}");
            assert!(backend.targets.is_empty(), "{address}");
        }
    }

    #[test]
    fn бюджет_проб_различает_n_minus_1_n_i_n_plus_1_и_отмену() {
        use super::{MeasureSpec, ProbeOutcome, measure};

        for (limit, expected_probes, expected_exhausted) in
            [(2, 2, true), (3, 3, false), (4, 3, false)]
        {
            let (mut backend, target, trigger, mut options, mut result) = fixture(
                &[
                    Ok(ProbeOutcome::Rejected),
                    Ok(ProbeOutcome::Rejected),
                    Ok(ProbeOutcome::Rejected),
                    Ok(ProbeOutcome::Rejected),
                ],
                &[],
            );
            options.repeats = 3;
            options.probe_limit = limit;
            options.confirm_clear = false;
            let spec = MeasureSpec {
                name: "budget-limit",
                cuts: &[],
                gap: std::time::Duration::ZERO,
                until_pass: false,
            };
            let tally = measure(
                &mut backend,
                &target,
                &trigger,
                &options,
                &mut result,
                spec,
                &mut |_, _, _, _| {},
            );
            assert_eq!(result.probes, expected_probes, "limit={limit}");
            assert!(result.probes <= limit);
            assert_eq!(result.probe_budget_exhausted, expected_exhausted);
            assert_eq!(tally.fail, expected_probes);
        }

        // Отмена не выставляется как исчерпание бюджета и не превышает лимит.
        let (mut backend, target, trigger, mut options, mut result) = fixture(
            &[
                Ok(ProbeOutcome::Rejected),
                Ok(ProbeOutcome::Rejected),
                Ok(ProbeOutcome::Rejected),
            ],
            &[],
        );
        let cancel = Arc::new(AtomicBool::new(false));
        options.cancel = Some(Arc::clone(&cancel));
        options.repeats = 3;
        options.probe_limit = 3;
        options.confirm_clear = false;
        backend.cancel_after = Some((cancel, 1));
        let spec = MeasureSpec {
            name: "budget-cancel",
            cuts: &[],
            gap: std::time::Duration::ZERO,
            until_pass: false,
        };
        measure(
            &mut backend,
            &target,
            &trigger,
            &options,
            &mut result,
            spec,
            &mut |_, _, _, _| {},
        );
        assert_eq!(result.probes, 1);
        assert!(!result.probe_budget_exhausted);
    }

    #[test]
    fn досрочно_завершаются_только_противоположные_подтверждённые_пробы() {
        use ProbeOutcome::{Accepted, AcceptedUnmarked, Rejected, Unproven};

        for (first, second, third, expected_probes) in [
            (Ok(Accepted), Ok(Rejected), Ok(Accepted), 2),
            (Ok(Rejected), Ok(Accepted), Ok(Rejected), 2),
            (Ok(Accepted), Ok(Unproven), Ok(Rejected), 3),
            (Ok(AcceptedUnmarked), Ok(Rejected), Ok(Accepted), 3),
            (
                Ok(Accepted),
                Err(ProbeError::Local("ошибка сокета".into())),
                Ok(Rejected),
                3,
            ),
            (Ok(Accepted), Ok(Accepted), Ok(Accepted), 3),
            (Ok(Rejected), Ok(Rejected), Ok(Rejected), 3),
        ] {
            let (mut backend, target, trigger, mut options, _) =
                fixture(&[first, second, third], &[]);
            options.repeats = 3;
            options.confirm_clear = false;
            options.full_detect_semantics = true;
            options.stop_on_mixed_baseline = true;
            options.probe_limit = 3;
            let result = super::run_with_backend(
                &format!("{}:{}", target.host, target.port),
                &trigger,
                options,
                &mut backend,
            );
            assert_eq!(result.probes, expected_probes, "{result:?}");
            if expected_probes == 2 {
                assert_eq!(result.verdict, Verdict::Flaky);
                assert_eq!(result.trace.len(), 1);
                assert_eq!((result.trace[0].pass, result.trace[0].fail), (1, 1));
                assert!(result.reason.ends_with("1 прошло из 2"));
            }
        }
    }

    #[test]
    fn clear_requires_two_additional_confirmation_probes() {
        let mut backend = ScriptedBackend {
            outcomes: [
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Rejected),
                Ok(ProbeOutcome::Rejected),
            ]
            .into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            // Эти тесты проверяют R2O cancelable-путь явно; production
            // default теперь donor-семантика.
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, 5);
        assert_eq!(backend.targets.len(), 5);
    }

    #[test]
    fn confirmed_clear_uses_five_successful_probes() {
        let mut backend = ScriptedBackend {
            outcomes: vec![Ok(ProbeOutcome::Accepted); 5].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            // Эти тесты проверяют R2O cancelable-путь явно; production
            // default теперь donor-семантика.
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Clear);
        assert_eq!(result.probes, 5);
        assert_eq!(backend.targets.len(), 5);
    }

    #[test]
    fn unmarked_success_is_inconclusive_after_confirmation_probes() {
        let mut backend = ScriptedBackend {
            outcomes: vec![Ok(ProbeOutcome::AcceptedUnmarked); 5].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            mark: Some(0x2d),
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(result.probes, 5);
        assert_eq!(backend.targets.len(), 5);
    }

    #[test]
    fn probe_outcomes_retain_mark_failure_state() {
        assert_eq!(
            ProbeOutcome::Accepted.with_mark_status(false),
            ProbeOutcome::AcceptedUnmarked
        );
        assert_eq!(
            ProbeOutcome::Rejected.with_mark_status(false),
            ProbeOutcome::RejectedUnmarked
        );
        assert_eq!(
            ProbeOutcome::Unproven.with_mark_status(false),
            ProbeOutcome::UnprovenUnmarked
        );
        assert_eq!(
            ProbeOutcome::AcceptedUnmarked.with_mark_status(true),
            ProbeOutcome::Accepted
        );
    }

    #[test]
    fn confirmation_transport_error_is_flaky() {
        let mut backend = ScriptedBackend {
            outcomes: [
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Err(ProbeError::DialTimeout("confirm timed out".into())),
                Ok(ProbeOutcome::Accepted),
            ]
            .into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            // Эти тесты проверяют R2O cancelable-путь явно; production
            // default теперь donor-семантика.
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, 5);
        assert!(result.reason.contains("1 из 2 опытов не состоялись"));
    }

    #[test]
    fn cancellation_after_baseline_prevents_clear_confirmation() {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend = ScriptedBackend {
            outcomes: vec![Ok(ProbeOutcome::Accepted); 3].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: Some((cancel.clone(), 3)),
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            cancel: Some(cancel),
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(result.probes, 3);
        assert!(result.stopped);
        assert_eq!(backend.targets.len(), 3);
    }

    #[test]
    fn all_baseline_connect_failures_are_unreachable_without_extra_retries() {
        let mut backend = ScriptedBackend {
            outcomes: vec![Err(ProbeError::DialTimeout("dial timed out".into())); 6].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            // Эти тесты проверяют R2O cancelable-путь явно; production
            // default теперь donor-семантика.
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Unreachable);
        assert_eq!(result.probes, 3);
        assert_eq!(backend.targets.len(), 3);
    }

    #[test]
    fn local_route_failures_are_not_remote_unreachable() {
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        for full_detect_semantics in [false, true] {
            for (label, error) in [
                (
                    "no route",
                    ProbeError::NoRoute("network is unreachable".into()),
                ),
                (
                    "process resources",
                    ProbeError::Local("too many open files".into()),
                ),
            ] {
                let mut backend = ScriptedBackend {
                    outcomes: vec![Err(error); 3].into(),
                    control_results: VecDeque::new(),
                    targets: Vec::new(),
                    controls: Vec::new(),
                    cancel_after: None,
                };
                let options = ClassifyOptions {
                    repeats: 3,
                    allow_loopback: true,
                    full_detect_semantics,
                    confirm_clear: true,
                    ..ClassifyOptions::default()
                };

                let result =
                    super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

                assert_eq!(
                    result.verdict,
                    Verdict::LocalFailure,
                    "{label}, full={full_detect_semantics}"
                );
                assert_eq!(result.probes, 3, "{label}");
                assert!(
                    result.reason.contains("локальн"),
                    "{label}: {}",
                    result.reason
                );
            }
        }
    }

    #[test]
    fn remote_refusal_stays_unreachable() {
        let mut backend = ScriptedBackend {
            outcomes: vec![Err(ProbeError::Transport("connection refused".into())); 3].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            full_detect_semantics: true,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Unreachable);
        assert!(result.reason.contains("нет TCP до цели"));
    }

    #[test]
    fn partial_baseline_transport_errors_continue_to_the_split_question() {
        let mut backend = ScriptedBackend {
            outcomes: [
                Ok(ProbeOutcome::Rejected),
                Ok(ProbeOutcome::Rejected),
                Err(ProbeError::Transport("connection refused".into())),
                Err(ProbeError::Transport("connection refused".into())),
                Err(ProbeError::Transport("connection refused".into())),
                Err(ProbeError::Transport("connection refused".into())),
            ]
            .into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = ClassifyOptions {
            repeats: 3,
            allow_loopback: true,
            // Эти тесты проверяют R2O cancelable-путь явно; production
            // default теперь donor-семантика.
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, 6);
        assert_eq!(backend.targets.len(), 6);
    }

    #[test]
    fn unproven_trigger_responses_keep_the_c_inconclusive_verdict() {
        let (mut backend, _, trigger, mut options, _) = fixture(&[], &[]);
        backend.outcomes = [
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Unproven),
            Ok(ProbeOutcome::Accepted),
            Ok(ProbeOutcome::Accepted),
            Ok(ProbeOutcome::Accepted),
        ]
        .into();
        options.repeats = 3;
        options.control = Some(Trigger {
            name: "control".into(),
            payload: b"WXYZ".to_vec(),
            accept: super::Accept::Any,
        });
        options.allow_loopback = true;

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(result.probes, 9);
    }

    #[test]
    fn recheck_requires_a_matching_marked_failure_and_one_fresh_control() {
        let (_, _, trigger, mut opts, _) = fixture(&[], &[]);
        opts.repeats = 3;
        let run = |ip, trigger: &Trigger, previous: Option<super::SeedWhole>, answers: Vec<_>| {
            let (mut backend, ..) = fixture(&answers, &[]);
            let mut options = opts.clone();
            options.seed_whole = previous;
            let base = super::run_base_with_backend_progress(
                ip,
                trigger,
                options,
                &mut backend,
                &mut |_, _, _, _| {},
            );
            assert_eq!(base.probes, backend.targets.len());
            base
        };
        use ProbeOutcome::*;
        for ip in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            let rejects = vec![Ok(Rejected); 3];
            let fresh = run(ip, &trigger, None, rejects.clone());
            assert!(fresh.blocked);
            assert_eq!(fresh.probes, 3);
            let seed = fresh.seed_whole.unwrap();
            let warm = run(ip, &trigger, Some(seed.clone()), vec![Ok(Rejected)]);
            assert_eq!(warm.probes, 1);
            assert!(warm.blocked);
            assert_eq!(warm.seed_whole.as_ref(), Some(&seed));
            let mut other = trigger.clone();
            other.payload.push(1);
            for (endpoint, hello) in [
                (ip, &other),
                ("192.0.2.2:443", &trigger),
                ("192.0.2.1:444", &trigger),
            ] {
                assert_eq!(
                    run(endpoint, hello, Some(seed.clone()), rejects.clone()).probes,
                    3
                );
            }
            for first in [
                Ok(Accepted),
                Ok(Unproven),
                Ok(RejectedUnmarked),
                Err(ProbeError::Local("no route".into())),
            ] {
                let mut answers = rejects.clone();
                answers[0] = first;
                let mixed = run(ip, &trigger, Some(seed.clone()), answers);
                assert_eq!(mixed.probes, 3);
                let mixed = mixed.seed_whole.unwrap();
                assert!(!mixed.all_rejected());
                assert_eq!(run(ip, &trigger, Some(mixed), rejects.clone()).probes, 3);
            }
            let clear = run(ip, &trigger, Some(seed), vec![Ok(Accepted); 3]);
            assert!(!clear.blocked);
            assert_eq!(clear.seed_whole.unwrap().pass, 3);
        }
    }

    #[test]
    fn seeded_baseline_preserves_unproven_response_counts() {
        let target = "192.0.2.44:443";
        let trigger = Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let mut base_backend = ScriptedBackend {
            outcomes: vec![Ok(ProbeOutcome::Unproven); 3].into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let base = super::run_base_with_backend_progress(
            target,
            &trigger,
            ClassifyOptions {
                repeats: 3,
                full_detect_semantics: false,
                confirm_clear: true,
                ..ClassifyOptions::default()
            },
            &mut base_backend,
            &mut |_, _, _, _| {},
        );
        assert_eq!(base.seed_whole.as_ref().map(|seed| seed.unproven), Some(3));

        let mut classifier_backend = ScriptedBackend {
            outcomes: vec![
                Ok(ProbeOutcome::Unproven),
                Ok(ProbeOutcome::Unproven),
                Ok(ProbeOutcome::Unproven),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
            ]
            .into(),
            control_results: VecDeque::new(),
            targets: Vec::new(),
            controls: Vec::new(),
            cancel_after: None,
        };
        let options = ClassifyOptions {
            repeats: 3,
            control: Some(Trigger {
                name: "control".into(),
                payload: b"WXYZ".to_vec(),
                accept: super::Accept::Any,
            }),
            seed_whole: base.seed_whole,
            full_detect_semantics: false,
            confirm_clear: true,
            ..ClassifyOptions::default()
        };

        let result = super::run_with_backend(target, &trigger, options, &mut classifier_backend);

        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(classifier_backend.targets.len(), 6);
    }

    #[test]
    fn partial_control_response_is_flaky_after_all_repeats() {
        let (mut backend, _, trigger, mut options, _) = fixture(&[], &[]);
        backend.outcomes = [
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Accepted),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
        ]
        .into();
        options.repeats = 3;
        options.control = Some(Trigger {
            name: "control".into(),
            payload: b"WXYZ".to_vec(),
            accept: super::Accept::Any,
        });
        options.allow_loopback = true;

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, 9);
    }

    #[test]
    fn control_transport_error_after_a_pass_is_flaky() {
        let (mut backend, _, trigger, mut options, _) = fixture(&[], &[]);
        backend.outcomes = [
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Rejected),
            Ok(ProbeOutcome::Accepted),
            Err(ProbeError::Transport("connection refused".into())),
            Err(ProbeError::Transport("connection refused".into())),
        ]
        .into();
        options.repeats = 3;
        options.control = Some(Trigger {
            name: "control".into(),
            payload: b"WXYZ".to_vec(),
            accept: super::Accept::Any,
        });
        options.allow_loopback = true;

        let result = super::run_with_backend("127.0.0.1:443", &trigger, options, &mut backend);

        assert_eq!(result.verdict, Verdict::Flaky);
        assert_eq!(result.probes, 9);
    }

    fn run_measure(
        backend: &mut ScriptedBackend,
        target: &ProbeTarget,
        trigger: &Trigger,
        options: &ClassifyOptions,
        result: &mut ClassifyResult,
    ) -> Tally {
        run_measure_with_progress(
            backend,
            target,
            trigger,
            options,
            result,
            &mut |_, _, _, _| {},
        )
    }

    fn run_measure_with_progress(
        backend: &mut ScriptedBackend,
        target: &ProbeTarget,
        trigger: &Trigger,
        options: &ClassifyOptions,
        result: &mut ClassifyResult,
        progress: &mut dyn FnMut(&str, usize, usize, usize),
    ) -> Tally {
        measure(
            backend,
            target,
            trigger,
            options,
            result,
            MeasureSpec {
                name: "split",
                cuts: &[2],
                gap: Duration::ZERO,
                until_pass: false,
            },
            progress,
        )
    }

    #[test]
    fn raw_connect_timeout_runs_control_then_retries_once_on_the_same_peer() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let (mut backend, target, trigger, options, mut result) =
            fixture(&[raw_timeout(peer), Ok(ProbeOutcome::Accepted)], &[Ok(())]);

        let tally = run_measure(&mut backend, &target, &trigger, &options, &mut result);

        assert_eq!(tally.pass, 1);
        assert_eq!(tally.fail, 0);
        assert_eq!(tally.errors, 0);
        assert_eq!(result.probes, 3);
        assert_eq!(backend.targets[0], ("split.example".into(), 443));
        assert_eq!(backend.targets[1], ("192.0.2.44".into(), 443));
        assert_eq!(backend.controls, [(peer, options.timeout, options.mark)]);
        assert_eq!(result.trace[1].probe, "transport:raw-connect");
        assert_eq!(result.trace[1].fail, 1);
        assert_eq!(result.trace[2].probe, "transport:tcp-control");
        assert_eq!(result.trace[2].pass, 1);
    }

    #[test]
    fn recovered_raw_connect_timeout_does_not_spend_an_extra_repeat() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let (mut backend, target, trigger, mut options, mut result) = fixture(
            &[
                raw_timeout(peer),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
                Ok(ProbeOutcome::Accepted),
            ],
            &[Ok(())],
        );
        options.repeats = 3;
        result.repeats = 3;
        let mut progress_events = Vec::new();
        let mut progress = |probe: &str, _: usize, pass: usize, fail: usize| {
            progress_events.push((probe.to_owned(), pass, fail));
        };

        let tally = run_measure_with_progress(
            &mut backend,
            &target,
            &trigger,
            &options,
            &mut result,
            &mut progress,
        );

        assert_eq!(tally.pass, 3);
        assert_eq!(tally.fail, 0);
        assert_eq!(result.probes, 5);
        let transport_units = progress_events
            .iter()
            .filter(|(probe, _, _)| probe.starts_with("transport:"))
            .map(|(_, pass, fail)| pass + fail)
            .sum::<usize>();
        let completed_question_units = progress_events
            .iter()
            .rev()
            .find(|(probe, _, _)| probe == "split")
            .map(|(_, pass, fail)| pass + fail)
            .unwrap();
        assert_eq!(transport_units + completed_question_units, 5);
        assert_eq!(backend.targets.len(), 4);
        assert_eq!(backend.controls.len(), 1);
    }

    #[test]
    fn failed_tcp_control_stops_without_retry_or_negative_probe() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let control_error = ProbeError::DialTimeout("dial tcp 192.0.2.44:443: i/o timeout".into());
        let (mut backend, target, trigger, options, mut result) = fixture(
            &[raw_timeout(peer), Ok(ProbeOutcome::Accepted)],
            &[Err(control_error.clone())],
        );

        let tally = run_measure(&mut backend, &target, &trigger, &options, &mut result);

        assert_eq!(tally.pass, 0);
        assert_eq!(tally.fail, 0);
        assert_eq!(tally.errors, 1);
        assert_eq!(tally.error, Some(control_error));
        assert_eq!(result.probes, 2);
        assert_eq!(backend.targets.len(), 1);
        assert_eq!(result.trace[2].probe, "transport:tcp-control");
        assert_eq!(result.trace[2].fail, 1);
    }

    #[test]
    fn repeated_raw_connect_timeout_is_reported_after_the_diagnostic_pair() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let (mut backend, target, trigger, options, mut result) =
            fixture(&[raw_timeout(peer), raw_timeout(peer)], &[Ok(())]);

        let tally = run_measure(&mut backend, &target, &trigger, &options, &mut result);

        assert_eq!(tally.pass, 0);
        assert_eq!(tally.fail, 0);
        assert_eq!(tally.errors, 1);
        assert_eq!(result.probes, 3);
        assert_eq!(backend.targets.len(), 2);
        assert_eq!(result.trace[3].probe, "transport:raw-connect-retry");
        assert_eq!(result.trace[3].fail, 1);
    }

    #[test]
    fn cancellation_after_raw_connect_does_not_start_the_tcp_control() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let (mut backend, target, trigger, mut options, mut result) =
            fixture(&[raw_timeout(peer), Ok(ProbeOutcome::Accepted)], &[Ok(())]);
        let cancel = Arc::new(AtomicBool::new(false));
        options.cancel = Some(Arc::clone(&cancel));
        let mut progress = |probe: &str, _, _, _| {
            if probe == "transport:raw-connect" {
                cancel.store(true, Ordering::Relaxed);
            }
        };

        let tally = run_measure_with_progress(
            &mut backend,
            &target,
            &trigger,
            &options,
            &mut result,
            &mut progress,
        );

        assert_eq!(tally.errors, 1);
        assert_eq!(tally.pass, 0);
        assert_eq!(result.probes, 1);
        assert!(backend.controls.is_empty());
    }

    #[test]
    fn cancellation_after_tcp_control_does_not_start_the_raw_retry() {
        let peer: SocketAddr = "192.0.2.44:443".parse().unwrap();
        let (mut backend, target, trigger, mut options, mut result) =
            fixture(&[raw_timeout(peer), Ok(ProbeOutcome::Accepted)], &[Ok(())]);
        let cancel = Arc::new(AtomicBool::new(false));
        options.cancel = Some(Arc::clone(&cancel));
        let mut progress = |probe: &str, _, _, _| {
            if probe == "transport:tcp-control" {
                cancel.store(true, Ordering::Relaxed);
            }
        };

        let tally = run_measure_with_progress(
            &mut backend,
            &target,
            &trigger,
            &options,
            &mut result,
            &mut progress,
        );

        assert_eq!(tally.errors, 1);
        assert_eq!(tally.pass, 0);
        assert_eq!(result.probes, 2);
        assert_eq!(backend.targets.len(), 1);
        assert_eq!(backend.controls.len(), 1);
    }

    struct BoundaryBackend {
        cancel: Arc<AtomicBool>,
        cancel_at: usize,
        outcomes: VecDeque<ProbeOutcome>,
        probes: usize,
        acks: usize,
    }

    impl ProbeBackend for BoundaryBackend {
        fn probe(&mut self, _request: ProbeRequest<'_>) -> Result<bool, ProbeError> {
            self.probes += 1;
            if self.probes == self.cancel_at {
                self.cancel.store(true, Ordering::Relaxed);
            }
            Ok(self.outcomes.pop_front().unwrap_or(ProbeOutcome::Rejected)
                == ProbeOutcome::Accepted)
        }

        fn neutral_ack(
            &mut self,
            _target: &ProbeTarget,
            _timeout: Duration,
            _mark: Option<u32>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<bool, ProbeError> {
            self.acks += 1;
            Ok(false)
        }
    }

    fn boundary_options(
        cancel: &Arc<AtomicBool>,
        full_detect_semantics: bool,
        control: Option<Trigger>,
    ) -> ClassifyOptions {
        ClassifyOptions {
            repeats: 1,
            allow_loopback: true,
            full_detect_semantics,
            confirm_clear: false,
            cancel: Some(Arc::clone(cancel)),
            control,
            ..ClassifyOptions::default()
        }
    }

    fn boundary_trigger() -> Trigger {
        Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        }
    }

    #[test]
    fn cancellation_during_split_stops_before_control_and_neutral_ack() {
        for full_detect_semantics in [false, true] {
            let cancel = Arc::new(AtomicBool::new(false));
            let mut backend = BoundaryBackend {
                cancel: Arc::clone(&cancel),
                cancel_at: 2,
                outcomes: VecDeque::new(),
                probes: 0,
                acks: 0,
            };
            let control = Trigger {
                name: "control".into(),
                payload: b"EFGH".to_vec(),
                accept: super::Accept::Any,
            };
            let options = boundary_options(&cancel, full_detect_semantics, Some(control));
            let result = super::run_with_backend(
                "127.0.0.1:443",
                &boundary_trigger(),
                options,
                &mut backend,
            );
            assert_eq!(backend.probes, 2);
            assert_eq!(backend.acks, 0);
            assert!(result.stopped);
            assert_eq!(result.verdict, Verdict::Inconclusive);
            assert_eq!(result.reason, super::R2O_CLASSIFY_CANCELLED_REASON);
            assert!(result.trace.iter().all(|obs| obs.probe != "control"));
            assert!(result.trace.iter().all(|obs| obs.probe != "neutral-ack"));
        }
    }

    #[test]
    fn cancellation_during_control_stops_before_neutral_ack() {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend = BoundaryBackend {
            cancel: Arc::clone(&cancel),
            cancel_at: 3,
            outcomes: VecDeque::new(),
            probes: 0,
            acks: 0,
        };
        let control = Trigger {
            name: "control".into(),
            payload: b"EFGH".to_vec(),
            accept: super::Accept::Any,
        };
        let options = boundary_options(&cancel, true, Some(control));
        let result =
            super::run_with_backend("127.0.0.1:443", &boundary_trigger(), options, &mut backend);
        assert_eq!(backend.probes, 3);
        assert_eq!(backend.acks, 0);
        assert!(result.stopped);
        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(result.reason, super::R2O_CLASSIFY_CANCELLED_REASON);
        assert!(result.trace.iter().all(|obs| obs.probe != "neutral-ack"));
    }

    #[test]
    fn cancellation_during_long_split_stops_before_next_question() {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend = BoundaryBackend {
            cancel: Arc::clone(&cancel),
            cancel_at: 3,
            outcomes: VecDeque::from([
                ProbeOutcome::Rejected,
                ProbeOutcome::Accepted,
                ProbeOutcome::Accepted,
            ]),
            probes: 0,
            acks: 0,
        };
        let options = boundary_options(&cancel, false, None);
        let result =
            super::run_with_backend("127.0.0.1:443", &boundary_trigger(), options, &mut backend);
        assert_eq!(backend.probes, 3);
        assert_eq!(result.trace.len(), 3);
        assert_eq!(result.trace[2].probe, "split-long");
        assert!(result.stopped);
        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(result.reason, super::R2O_CLASSIFY_CANCELLED_REASON);
    }
}

#[cfg(test)]
mod qtrace_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn reverse_note_matches_c_verdict() {
        let modern = Trigger::tls13("modern.example").unwrap();
        assert_eq!(super::r2o_reverse_note(&modern), "");
        let legacy = Trigger::tls("legacy.example").unwrap();
        assert_eq!(
            super::r2o_reverse_note(&legacy),
            "; форма TLS 1.2 — обратное направление не проверено"
        );
        let unknown = Trigger {
            name: "raw".into(),
            payload: vec![0x16, 0x03, 0x01],
            accept: Accept::Any,
        };
        assert_eq!(
            super::r2o_reverse_note(&unknown),
            "; вид приветствия не разобран — обратное направление не проверено"
        );
    }

    #[test]
    fn looks_like_tls_matches_core_verdict_rule() {
        assert!(looks_like_tls(&[0x16, 3, 1]));
        assert!(!looks_like_tls(&[]));
        assert!(!looks_like_tls(&[0x17, 3, 3]));
    }

    fn observation(probe: &str, pass: usize, fail: usize, error: Option<&str>) -> Observation {
        Observation {
            probe: probe.into(),
            cuts: Vec::new(),
            delay: Duration::ZERO,
            pass,
            fail,
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn trace_questions_matches_c_for_property_observations() {
        let mut result = ClassifyResult::new("example.com:443", 3);
        result
            .trace
            .push(observation("свойство:timestamps", 2, 1, None));
        result.trace.push(observation("base", 3, 0, None));
        result
            .trace
            .push(observation("свойство:checksum", 0, 3, None));
        result
            .trace
            .push(observation("свойство:md5", 1, 0, Some("local")));
        let trace = trace_questions(&result);
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[0].label, "timestamps");
        assert_eq!((trace[0].sent, trace[0].answered), (3, 2));
        assert_eq!(trace[0].outcome, QuestionOutcome::Yes);
        assert_eq!(trace[1].outcome, QuestionOutcome::No);
        assert_eq!(trace[2].outcome, QuestionOutcome::Unknown);

        let long = format!("свойство:{}", "я".repeat(40));
        result.trace.push(observation(&long, 1, 0, None));
        let trace = trace_questions(&result);
        let label = &trace.last().unwrap().label;
        assert!(label.len() <= 63);
        assert!(std::str::from_utf8(label.as_bytes()).is_ok());
    }

    #[test]
    fn trace_questions_is_bounded_and_notes_match_c() {
        let mut result = ClassifyResult::new("example.com:443", 3);
        for _ in 0..20 {
            result
                .trace
                .push(observation("свойство:timestamps", 1, 1, None));
        }
        assert_eq!(trace_questions(&result).len(), QTRACE_MAX);

        note_gap_loss(&mut result, 0);
        assert!(result.notes.is_empty());
        note_gap_loss(&mut result, 20);
        assert!(result.notes[0].contains("20 мс"));

        let mut options = ClassifyOptions::default();
        cross_check_tls12(&mut result, &options, "");
        assert_eq!(result.notes.len(), 1);
        options.cross_check_tls12 = true;
        cross_check_tls12(&mut result, &options, "");
        assert_eq!(result.covers_tls12, TriState::Unset);
        assert!(result.notes.last().unwrap().contains("НЕ ПРОВЕРЕНО"));
    }

    #[test]
    fn pause_note_matches_c_text() {
        let mut out = String::new();
        for gap in [0_u32, 1, 60_000, u32::MAX] {
            out.push_str(&format!("gap {gap} {}\n", super::pause_note(gap)));
        }
        if let Ok(path) = std::env::var("R2O_PAUSE_NOTE_DIFF_OUTPUT") {
            std::fs::write(path, &out).unwrap();
        }
        assert_eq!(super::pause_note(0), "замерено без пауз между кусками");
        assert_eq!(
            super::pause_note(60_000),
            "замерено с паузой 60000 мкс между кусками"
        );
        assert_eq!(
            super::pause_note(u32::MAX),
            "замерено с паузой 4294967295 мкс между кусками"
        );
    }

    #[test]
    fn strategy_for_matches_c_format() {
        assert_eq!(
            super::strategy_for(1),
            "--lua-desync=multisplit:payload=unknown:dir=out:pos=1"
        );
        assert_eq!(
            super::strategy_for(7),
            "--lua-desync=multisplit:payload=unknown:dir=out:pos=7"
        );
    }

    #[test]
    fn map_verdict_matches_donor_table() {
        use super::{Verdict, r2o_map_verdict};
        let expected = [
            (0, Verdict::Inconclusive),
            (1, Verdict::Clear),
            (2, Verdict::Prefix),
            (3, Verdict::WholePacket),
            (4, Verdict::Opaque),
            (5, Verdict::Inconclusive),
            (6, Verdict::Address),
            // C: POISONABLE намеренно сводится к OPAQUE.
            (7, Verdict::Opaque),
            (8, Verdict::Flaky),
            (9, Verdict::Unreachable),
            (10, Verdict::Response),
            (11, Verdict::Inconclusive),
        ];
        for (code, verdict) in expected {
            assert_eq!(r2o_map_verdict(code), verdict, "код {code}");
        }
    }

    #[test]
    fn poison_has_fake_and_same_match_c() {
        use super::{Poison, poison_has_fake, poison_same};

        let base = Poison::default();
        assert!(!poison_has_fake(&base));
        for mutate in [
            |poison: &mut Poison| poison.badsum = true,
            |poison: &mut Poison| poison.md5 = true,
            |poison: &mut Poison| poison.ttl = 1,
            |poison: &mut Poison| poison.autottl = true,
            |poison: &mut Poison| poison.seq_shift = -1,
            |poison: &mut Poison| poison.tcp_ts = true,
        ] {
            let mut poison = base.clone();
            mutate(&mut poison);
            assert!(poison_has_fake(&poison));
        }
        for mutate in [
            |poison: &mut Poison| poison.syn_data = true,
            |poison: &mut Poison| poison.oob = true,
            |poison: &mut Poison| poison.fake_between = true,
        ] {
            let mut poison = base.clone();
            poison.badsum = true;
            mutate(&mut poison);
            assert!(!poison_has_fake(&poison));
        }

        let a = Poison {
            name: "a".into(),
            badsum: true,
            repeats: 0,
            ..Poison::default()
        };
        let mut b = Poison {
            name: "b".into(),
            badsum: true,
            repeats: 1,
            ..Poison::default()
        };
        assert!(poison_same(&a, &b));
        assert!(a.same_hypothesis(&b));
        b.repeats = 2;
        assert!(!poison_same(&a, &b));
        b.repeats = 1;
        b.ttl = 1;
        assert!(!poison_same(&a, &b));

        // Полное сравнение: autottl входит, как в C `memcmp` всего struct.
        let mut with_autottl = a.clone();
        with_autottl.autottl = true;
        assert!(!poison_same(&a, &with_autottl));
        assert!(!a.same_hypothesis(&with_autottl));
        let mut renamed = a.clone();
        renamed.name = "other".into();
        assert!(poison_same(&a, &renamed));
    }

    #[test]
    fn note_caps_and_truncates_like_c() {
        let mut result = ClassifyResult::new("example.com:443", 3);
        for index in 0..12 {
            super::push_note(&mut result, format!("note-{index}"));
        }
        assert_eq!(result.notes.len(), super::NOTES_MAX);

        let mut long = ClassifyResult::new("example.com:443", 3);
        super::push_note(&mut long, "я".repeat(400));
        assert!(long.notes[0].len() <= super::NOTE_LEN - 1);
        assert!(std::str::from_utf8(long.notes[0].as_bytes()).is_ok());
    }

    #[test]
    fn dial_deadline_err_matches_c() {
        use super::dial_deadline_err;
        assert!(dial_deadline_err("dial tcp 192.0.2.1:443: i/o timeout"));
        assert!(!dial_deadline_err(""));
        assert!(!dial_deadline_err("read tcp 192.0.2.1:443: i/o timeout"));
        assert!(!dial_deadline_err(
            "dial tcp 192.0.2.1:443: connection refused"
        ));
    }

    #[test]
    fn trace_add_overwrites_last_slot_when_full_like_c() {
        let mut result = ClassifyResult::new("example.com:443", 3);
        for index in 0..TRACE_MAX {
            super::add_observation(&mut result, &format!("probe-{index}"), &[], Duration::ZERO);
        }
        assert_eq!(result.trace.len(), TRACE_MAX);
        let index = super::add_observation(&mut result, "overflow", &[], Duration::ZERO);
        assert_eq!(index, TRACE_MAX - 1);
        assert_eq!(result.trace.len(), TRACE_MAX);
        assert_eq!(result.trace[TRACE_MAX - 1].probe, "overflow");
    }

    #[test]
    fn trigger_sni_and_opts_skipped_match_c() {
        let tls = Trigger {
            name: "tls:example.test".into(),
            payload: Vec::new(),
            accept: Accept::Any,
        };
        assert_eq!(tls.sni(), "example.test");
        let raw = Trigger {
            name: "raw:12B".into(),
            payload: Vec::new(),
            accept: Accept::Any,
        };
        assert_eq!(raw.sni(), "");
        let bare = Trigger {
            name: "tls:".into(),
            payload: Vec::new(),
            accept: Accept::Any,
        };
        assert_eq!(bare.sni(), "");

        let mut options = ClassifyOptions::default();
        options.skip_poisons = vec!["badsum".into(), "disorder".into()];
        assert!(super::opts_skipped(&options, "badsum"));
        assert!(!super::opts_skipped(&options, "Badsum"));
        assert!(!super::opts_skipped(&options, "split"));
        assert!(!super::poison_selected(&options, "badsum"));
        assert!(super::poison_selected(&options, "split"));
        options.only_poison = Some("badsum".into());
        assert!(!super::poison_selected(&options, "badsum"));
        assert!(!super::poison_selected(&options, "split"));
    }

    #[test]
    fn production_defaults_use_donor_classify_semantics() {
        // C `r2o_classify_run` всегда идёт полным деревом и не добавляет
        // R2O-подтверждение whole; production discovery наследует default.
        let options = ClassifyOptions::default();
        assert!(options.full_detect_semantics);
        assert!(!options.confirm_clear);
    }

    #[test]
    fn opts_defaults_match_c_and_keep_explicit_values() {
        let defaults = ClassifyOptions {
            repeats: 0,
            timeout: Duration::ZERO,
            write_gap: Duration::ZERO,
            long_gap: Duration::ZERO,
            ..ClassifyOptions::default()
        };
        let filled = super::configured_options(defaults);
        assert_eq!(filled.repeats, 3);
        assert_eq!(filled.timeout, Duration::from_secs(6));
        assert_eq!(filled.write_gap, Duration::from_millis(60));
        assert_eq!(filled.long_gap, Duration::from_millis(700));

        let explicit = ClassifyOptions {
            repeats: 7,
            timeout: Duration::from_secs(2),
            write_gap: Duration::from_millis(5),
            long_gap: Duration::from_millis(9),
            ..ClassifyOptions::default()
        };
        let kept = super::configured_options(explicit.clone());
        assert_eq!(kept.repeats, 7);
        assert_eq!(kept.timeout, Duration::from_secs(2));
        assert_eq!(kept.write_gap, Duration::from_millis(5));
        assert_eq!(kept.long_gap, Duration::from_millis(9));
        assert_eq!(explicit.repeats, 7);
    }

    #[test]
    fn classify_cancelled_reason_matches_c() {
        assert_eq!(
            super::R2O_CLASSIFY_CANCELLED_REASON,
            "профильный замер отменён: пришёл снимок приветствия клиента"
        );
        let mut result = super::ClassifyResult::new("192.0.2.1:443", 3);
        result.probes = 2;
        super::finish_cancelled(
            &mut result,
            &super::ClassifyOptions::default(),
            std::time::Instant::now(),
        );
        assert_eq!(result.verdict, super::Verdict::Inconclusive);
        assert_eq!(result.reason, super::R2O_CLASSIFY_CANCELLED_REASON);
    }

    #[test]
    fn client_offers_ts_matches_c_unknown_and_known() {
        use r2o_core::control::{TCP_PROFILE_NO_TS, TCP_PROFILE_TS, TCP_PROFILE_UNKNOWN};

        // Снятые опции клиента важнее профиля триггера.
        assert!(super::client_offers_ts(Some(true), TCP_PROFILE_NO_TS));
        assert!(!super::client_offers_ts(Some(false), TCP_PROFILE_TS));
        // Неизвестные опции: C берёт профиль триггера (`!= NO_TS`).
        assert!(super::client_offers_ts(None, TCP_PROFILE_UNKNOWN));
        assert!(super::client_offers_ts(None, TCP_PROFILE_TS));
        assert!(!super::client_offers_ts(None, TCP_PROFILE_NO_TS));
    }

    #[test]
    fn seed_input_matches_c_vectors() {
        let trigger = super::Trigger {
            name: "t".into(),
            payload: vec![0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b],
            accept: super::Accept::Any,
        };
        let target = |host: &str, port: u16| super::ProbeTarget::new(host.into(), port);
        // Векторы сняты с C `seed_input_of` (sched.c:2667-2673):
        // FNV-1a по байтам приветствия, IP-строке, порту, затем XOR длины.
        assert_eq!(
            super::seed_input(&trigger, &target("203.0.113.9", 443)),
            0x03fb_4701_6337_9dbd
        );
        assert_eq!(
            super::seed_input(&trigger, &target("2001:db8::1", 8443)),
            0x5caa_4ac4_e313_35ca
        );
        assert_eq!(
            super::seed_input(&trigger, &target("example.com", 443)),
            0x0c1b_bd50_d3cb_3f7d
        );

        let empty = super::Trigger {
            name: "e".into(),
            payload: Vec::new(),
            accept: super::Accept::Any,
        };
        assert_eq!(
            super::seed_input(&empty, &target("", 0)),
            0x44bd_2bd4_73cc_f799
        );
    }
}

#[cfg(test)]
mod probes_word_tests {
    use super::{Poison, arm_from_poison, probes_word};

    #[test]
    fn probes_word_matches_c_declension() {
        for (n, expected) in [
            (0, "опытов"),
            (1, "опыт"),
            (2, "опыта"),
            (3, "опыта"),
            (4, "опыта"),
            (5, "опытов"),
            (10, "опытов"),
            (11, "опытов"),
            (12, "опытов"),
            (13, "опытов"),
            (14, "опытов"),
            (15, "опытов"),
            (21, "опыт"),
            (22, "опыта"),
            (25, "опытов"),
            (101, "опыт"),
            (111, "опытов"),
            (112, "опытов"),
            (121, "опыт"),
        ] {
            assert_eq!(probes_word(n), expected, "probes_word({n})");
        }
    }

    #[test]
    fn arm_from_poison_regression() {
        fn print_arm(name: &str, poison: &Poison) -> String {
            match arm_from_poison(poison) {
                Err(why) => format!("arm|{name}|-1|{why}\n"),
                Ok(arm) => format!(
                    "arm|{name}|0||{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                    arm.seqovl,
                    u8::from(arm.seqovl_hello),
                    u8::from(arm.badsum),
                    arm.repeats,
                    arm.gap_ms,
                    u8::from(arm.disorder),
                    arm.disorder_pos,
                    u8::from(arm.between),
                    arm.ttl,
                    u8::from(arm.autottl),
                    arm.autottl_delta,
                    arm.autottl_min,
                    arm.autottl_max,
                    u8::from(arm.seq_out),
                    u8::from(arm.decoy_hello),
                    u8::from(arm.md5),
                    u8::from(arm.tcpts),
                    u8::from(arm.tcpts_up),
                    u8::from(arm.ipidzero),
                    u8::from(arm.oob),
                    arm.split_pos
                ),
            }
        }

        let mut output = String::new();
        let mut poison = Poison::default();
        output.push_str(&print_arm("default", &poison));
        poison.ttl = 8;
        output.push_str(&print_arm("ttl", &poison));
        poison = Poison::default();
        poison.seq_shift = -66_000;
        output.push_str(&print_arm("seq-out", &poison));
        poison.seq_shift = -123;
        output.push_str(&print_arm("seq-invalid", &poison));
        poison = Poison::default();
        poison.disorder = true;
        poison.disorder_pos = 2;
        output.push_str(&print_arm("disorder-pos", &poison));
        poison = Poison::default();
        poison.syn_data = true;
        output.push_str(&print_arm("syn-data", &poison));
        poison = Poison::default();
        poison.oob = true;
        output.push_str(&print_arm("oob", &poison));
        poison = Poison::default();
        poison.md5 = true;
        output.push_str(&print_arm("md5", &poison));
        poison = Poison::default();
        poison.tcp_ts = true;
        poison.decoy_hello = true;
        poison.repeats = 8;
        poison.split_pos = 2;
        output.push_str(&print_arm("composite", &poison));
        poison = Poison::default();
        poison.seqovl_exact = true;
        poison.seqovl = 681;
        output.push_str(&print_arm("seqovl-exact", &poison));
        poison = Poison::default();
        poison.seqovl = 5;
        output.push_str(&print_arm("seqovl", &poison));
        poison = Poison::default();
        poison.fake_between = true;
        poison.badsum = true;
        poison.repeats = 7;
        poison.gap_ms = 300;
        output.push_str(&print_arm("between", &poison));
        poison = Poison::default();
        poison.autottl = true;
        poison.autottl_delta = -3;
        poison.autottl_min = 2;
        poison.autottl_max = 10;
        output.push_str(&print_arm("autottl", &poison));
        poison = Poison::default();
        poison.tcp_ts = true;
        poison.tcp_ts_up = true;
        output.push_str(&print_arm("ts-up", &poison));
        poison = Poison::default();
        poison.repeats = -2;
        poison.gap_ms = -5;
        poison.ttl = -1;
        poison.disorder_pos = -4;
        poison.autottl_min = -2;
        poison.autottl_max = -3;
        output.push_str(&print_arm("negative", &poison));
        poison = Poison::default();
        poison.badsum = true;
        poison.repeats = 0;
        output.push_str(&print_arm("badsum-default-copy", &poison));
        if let Ok(path) = std::env::var("R2O_ARM_FROM_POISON_OUTPUT") {
            std::fs::write(path, &output).expect("write arm-from-poison output");
        }
        assert!(output.contains("arm|ttl|0||0|0|0|1|"));
        assert!(output.contains("arm|syn-data|-1|данные в SYN"));
    }
}

#[cfg(test)]
mod verdict_name_tests {
    #[test]
    fn new_verdict_classes_carry_c_codes_and_names() {
        use super::{Verdict, r2o_sched_verdict_name_for};
        assert_eq!(Verdict::NoQuic.sched_code(), 9);
        assert_eq!(Verdict::LocalAddress.sched_code(), 10);
        assert_eq!(Verdict::LocalFailure.sched_code(), 11);
        assert_eq!(
            r2o_sched_verdict_name_for(Verdict::NoQuic),
            "хост не обслуживает HTTP/3"
        );
        assert_eq!(
            r2o_sched_verdict_name_for(Verdict::LocalAddress),
            "имя разрешается в приватный адрес"
        );
        assert_eq!(
            r2o_sched_verdict_name_for(Verdict::LocalFailure),
            "локальная ошибка маршрута или ресурса"
        );
        assert_eq!(Verdict::NoQuic.as_str(), "no_quic");
        assert_eq!(Verdict::LocalAddress.as_str(), "local_address");
        assert_eq!(Verdict::LocalFailure.as_str(), "local_failure");
    }
}

#[cfg(test)]
mod progress_seen_tests {
    #[test]
    fn seeded_whole_measure_reports_zero_probes() {
        let target = super::ProbeTarget::new("seed.example".into(), 443);
        let trigger = super::Trigger {
            name: "fixture".into(),
            payload: b"ABCD".to_vec(),
            accept: super::Accept::Any,
        };
        let options = super::ClassifyOptions {
            repeats: 1,
            seed_whole: Some(super::SeedWhole {
                input: super::seed_input(&trigger, &target),
                repeats: 1,
                pass: 1,
                fail: 0,
                errors: 0,
                unproven: 0,
                marked: true,
                error: None,
            }),
            ..super::ClassifyOptions::default()
        };
        let mut result = super::ClassifyResult::new("seed.example:443", 1);
        let mut notes = Vec::new();
        let tally = super::measure(
            &mut super::TcpProbeBackend,
            &target,
            &trigger,
            &options,
            &mut result,
            super::MeasureSpec {
                name: "whole",
                cuts: &[],
                gap: std::time::Duration::ZERO,
                until_pass: false,
            },
            &mut |probe, probes, pass, fail| {
                notes.push((probe.to_owned(), probes, pass, fail));
            },
        );
        assert_eq!(notes, vec![("whole".to_owned(), 0, 0, 0)]);
        assert_eq!(tally.pass, 1);
    }
}

#[cfg(test)]
mod hello_ack_tests {
    use super::{
        ClassifyOptions, ProbeBackend, ProbeError, ProbeOutcome, ProbeRequest, ProbeTarget,
        Trigger, Verdict,
    };
    use crate::response::ClientHelloAck;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    struct HelloAckBackend {
        ack: ClientHelloAck,
        hello_len: usize,
    }

    impl ProbeBackend for HelloAckBackend {
        fn probe(&mut self, _request: ProbeRequest<'_>) -> Result<bool, ProbeError> {
            Ok(false)
        }

        fn probe_outcome(
            &mut self,
            _request: ProbeRequest<'_>,
        ) -> Result<ProbeOutcome, ProbeError> {
            Ok(ProbeOutcome::Rejected)
        }

        fn neutral_ack(
            &mut self,
            _target: &ProbeTarget,
            _timeout: Duration,
            _mark: Option<u32>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<bool, ProbeError> {
            Ok(true)
        }

        fn client_hello_ack(
            &mut self,
            _target: &ProbeTarget,
            hello: &[u8],
            _timeout: Duration,
            _mark: Option<u32>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<ClientHelloAck, ProbeError> {
            self.hello_len = hello.len();
            Ok(self.ack)
        }
    }

    #[test]
    fn hello_ack_turns_silent_response_into_response_verdict() {
        let trigger = Trigger::tls("example.com").unwrap();
        let control = Trigger::tls("control.example").unwrap();
        let options = ClassifyOptions {
            repeats: 1,
            timeout: Duration::from_millis(50),
            mark: Some(0x2d),
            control: Some(control),
            no_raw: true,
            ..ClassifyOptions::default()
        };
        let mut acked = HelloAckBackend {
            ack: ClientHelloAck::Acked,
            hello_len: 0,
        };
        let result =
            super::run_with_backend("192.0.2.20:443", &trigger, options.clone(), &mut acked);
        assert_eq!(result.verdict, Verdict::Response);
        assert!(result.reason.contains("подтвердил ClientHello"));
        assert_eq!(acked.hello_len, trigger.payload.len());

        let mut silent = HelloAckBackend {
            ack: ClientHelloAck::NotAcked,
            hello_len: 0,
        };
        let result = super::run_with_backend("192.0.2.20:443", &trigger, options, &mut silent);
        assert_eq!(result.verdict, Verdict::Inconclusive);
        assert_eq!(silent.hello_len, trigger.payload.len());
    }

    #[test]
    fn hello_ack_reply_is_direct_clear_but_close_is_inconclusive() {
        let trigger = Trigger::tls("example.com").unwrap();
        let control = Trigger::tls("control.example").unwrap();
        let options = ClassifyOptions {
            repeats: 1,
            timeout: Duration::from_millis(50),
            mark: Some(0x2d),
            control: Some(control.clone()),
            no_raw: true,
            ..ClassifyOptions::default()
        };
        let mut replied = HelloAckBackend {
            ack: ClientHelloAck::Replied,
            hello_len: 0,
        };
        let result =
            super::run_with_backend("192.0.2.20:443", &trigger, options.clone(), &mut replied);
        assert_eq!(result.verdict, Verdict::Clear);
        assert!(result.reason.contains("TLS-рукопожатия"));

        for ack in [
            ClientHelloAck::TlsAlert,
            ClientHelloAck::OtherProtocol,
            ClientHelloAck::Incomplete,
            ClientHelloAck::Closed,
        ] {
            let mut backend = HelloAckBackend { ack, hello_len: 0 };
            let result =
                super::run_with_backend("192.0.2.20:443", &trigger, options.clone(), &mut backend);
            assert_eq!(result.verdict, Verdict::Inconclusive, "{ack:?}");
            assert_ne!(result.verdict, Verdict::Clear, "{ack:?}");
        }
        // Адресный путь без SNI использует тот же разбор ответа: алерт и
        // частичный заголовок не дают окончательный Clear.
        let address_trigger = Trigger::tls_without_sni(false).unwrap();
        for ack in [
            ClientHelloAck::TlsAlert,
            ClientHelloAck::OtherProtocol,
            ClientHelloAck::Incomplete,
        ] {
            let mut backend = HelloAckBackend { ack, hello_len: 0 };
            let result = super::run_with_backend(
                "192.0.2.20:443",
                &address_trigger,
                options.clone(),
                &mut backend,
            );
            assert_eq!(result.verdict, Verdict::Inconclusive, "address {ack:?}");
        }
    }
}
