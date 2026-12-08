use crate::plan::{
    PLAN_MAGIC, Plan, PlanError, REC_TCP_ORDER, REC_TLS_RECORD_SPLIT, TcpOrder, TlsRecordSplit,
};

const REC_ID: u16 = 0x0001;
const REC_PROTO: u16 = 0x0002;
const REC_PAYLOAD: u16 = 0x0010;
const REC_POISON: u16 = 0x0011;
const REC_POISON_FIELDS: u16 = 0x0012;
const REC_POISON_TCP: u16 = 0x0013;
const REC_SPLIT: u16 = 0x0100;
const REC_FAKE: u16 = 0x0101;
const REC_SEQOVL: u16 = 0x0102;
const REC_ORDER: u16 = 0x0103;
const REC_GUARD: u16 = 0x0104;
const REC_PACE: u16 = 0x0105;
const REC_INPUT: u16 = 0x0106;
const REC_SETTLE: u16 = 0x0107;
const REC_SEGMENT: u16 = 0x0108;
const REC_WIRE: u16 = 0x0109;
const REC_INPUT_TLS: u16 = 0x010a;
const REC_INPUT_TCP_FLAGS: u16 = 0x0112;
const REC_DELAY: u16 = 0x010b;
const REC_IPFRAG: u16 = 0x010c;
const REC_OOB: u16 = 0x010d;
const REC_UDPLEN: u16 = 0x010e;
const REC_QSPLIT: u16 = 0x010f;
const REC_QDENY: u16 = 0x0110;
const REC_AUTOTTL: u16 = 0x0111;

pub const MAX_DIRECTIVES: usize = 8;
pub const MAX_LINE_BYTES: usize = 8191;
const MAX_PLAN_BYTES: usize = 65_000;
pub const MAX_PAYLOADS: usize = 8;
pub const MAX_POISONS: usize = 8;
pub const MAX_SPLITS: usize = 8;
pub const MAX_FAKES: usize = 8;
const MAX_SEQOVLS: usize = 4;

#[derive(Default)]
struct ParsedPlan {
    header_seen: bool,
    schema: u16,
    minexec: u16,
    id: [u8; 16],
    transport: u8,
    proto: u8,
    payloads: Vec<(u16, Vec<u8>)>,
    poisons: Vec<Vec<u8>>,
    poison_fields: Vec<Vec<u8>>,
    poison_tcp: Vec<Vec<u8>>,
    autottls: Vec<Vec<u8>>,
    splits: Vec<Vec<u8>>,
    fakes: Vec<Vec<u8>>,
    seqovls: Vec<Vec<u8>>,
    order: u8,
    permutation: Option<Vec<u8>>,
    order_seen: bool,
    order_scope: Option<(std::net::SocketAddr, String)>,
    record_split: Option<u16>,
    guards: u8,
    pace_us: u32,
    input: Option<Vec<u8>>,
    input_tls: bool,
    input_tcp_flags: Option<u16>,
    settle_us: u32,
    segment_size: u32,
    wire_profile: u8,
    delay_us: u32,
    ipfrag: u8,
    oob: Option<Vec<u8>>,
    udplen: u16,
    qsplit: u8,
    qdeny: u8,
}

/// Результат компиляции и проверки тем же парсером, который использует datapath.
pub struct CompiledPlan {
    records: Vec<u8>,
    plan: Plan,
}

impl CompiledPlan {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    pub fn records(&self) -> &[u8] {
        &self.records
    }

    pub fn into_parts(self) -> (Vec<u8>, Plan) {
        (self.records, self.plan)
    }

    /// Для D2KP меняется только magic уже проверенного контейнера.
    pub fn into_wire(self, legacy: bool) -> Result<Vec<u8>, PlanError> {
        self.into_wire_parts(legacy).map(|(records, _)| records)
    }

    pub fn into_wire_parts(mut self, legacy: bool) -> Result<(Vec<u8>, Plan), PlanError> {
        if legacy {
            self.records[..PLAN_MAGIC.len()].copy_from_slice(&self.plan.wire_magic(true)?);
        }
        Ok(self.into_parts())
    }
}

/// Скомпилировать текст `r2o-plan` в канонический формат R2OP для передачи.
pub fn compile_text(text: &str) -> Result<Vec<u8>, String> {
    compile_plan(text).map(|compiled| compiled.records)
}

/// Подготовить R2OP и вернуть уже разобранный план для preflight.
pub fn compile_plan(text: &str) -> Result<CompiledPlan, String> {
    if text.as_bytes().contains(&0) {
        return Err("plan text contains NUL".into());
    }
    let mut plan = ParsedPlan::default();
    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(format!("line {line_number} exceeds 8191 bytes"));
        }
        let line = raw_line.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = [""; MAX_DIRECTIVES];
        let mut count = 0;
        for field in line.split([' ', '\t']).filter(|field| !field.is_empty()) {
            let Some(slot) = tokens.get_mut(count) else {
                return Err(format!("line {line_number}: more than 8 fields"));
            };
            *slot = field;
            count += 1;
        }
        let fields = &tokens[..count];
        let parse_error = |message: &str| format!("line {line_number}: {message}");
        match fields[0] {
            "r2o-plan" | "d2k-plan" => {
                require_fields(
                    fields,
                    3,
                    line_number,
                    "plan header expects schema and minexec",
                )?;
                plan.schema = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("invalid schema"))?
                    as u16;
                plan.minexec = number(fields[2], u16::MAX as u64)
                    .map_err(|_| parse_error("invalid minexec"))?
                    as u16;
                plan.header_seen = true;
            }
            "id" => {
                require_fields(fields, 2, line_number, "id expects one hex word")?;
                let raw = fields[1].as_bytes();
                let invalid_id = || parse_error("id must be 16 bytes of hex");
                if raw.len() != 2 * plan.id.len() {
                    return Err(invalid_id());
                }
                for (byte, pair) in plan.id.iter_mut().zip(raw.as_chunks::<2>().0) {
                    let high = hex_nibble(pair[0]).ok_or_else(invalid_id)?;
                    let low = hex_nibble(pair[1]).ok_or_else(invalid_id)?;
                    *byte = (high << 4) | low;
                }
            }
            "proto" => {
                require_fields(
                    fields,
                    3,
                    line_number,
                    "proto expects transport and protocol",
                )?;
                plan.transport = match fields[1] {
                    "tcp" => 6,
                    "udp" => 17,
                    _ => return Err(parse_error("unknown transport")),
                };
                plan.proto = match fields[2] {
                    "unknown" => 0,
                    "tls" => 1,
                    "quic" => 2,
                    "voice" => 3,
                    "http" => 4,
                    _ => return Err(parse_error("unknown protocol")),
                };
            }
            "payload" => {
                if !(2..=3).contains(&fields.len()) || plan.payloads.len() >= MAX_PAYLOADS {
                    return Err(parse_error("payload expects id and optional hex bytes"));
                }
                let id = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("payload id is out of range"))?
                    as u16;
                let bytes = hex(fields.get(2).copied().unwrap_or(""))
                    .map_err(|_| parse_error("invalid payload hex"))?;
                plan.payloads.push((id, bytes));
            }
            "payload-pad" | "payload-pad64" => {
                if !(4..=5).contains(&fields.len()) || plan.payloads.len() >= MAX_PAYLOADS {
                    return Err(parse_error(
                        "payload-pad expects id, length, fill, and optional prefix",
                    ));
                }
                let id = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("invalid payload-pad id"))?
                    as u16;
                let length = number(fields[2], 65_533)
                    .map_err(|_| parse_error("invalid payload-pad length"))?
                    as usize;
                let fill = number(fields[3], u8::MAX as u64)
                    .map_err(|_| parse_error("invalid payload-pad fill"))?
                    as u8;
                if id == 0 || length == 0 {
                    return Err(parse_error("payload-pad id and length must be positive"));
                }
                let prefix_text = fields.get(4).copied().unwrap_or("");
                let prefix = if fields[0] == "payload-pad64" {
                    base64(prefix_text).map_err(|_| parse_error("invalid payload-pad64 prefix"))?
                } else {
                    hex(prefix_text).map_err(|_| parse_error("invalid payload-pad prefix"))?
                };
                if prefix.len() > length {
                    return Err(parse_error("payload-pad prefix exceeds output length"));
                }
                let mut bytes = vec![fill; length];
                bytes[..prefix.len()].copy_from_slice(&prefix);
                plan.payloads.push((id, bytes));
            }
            "payload-slice" => {
                require_fields(
                    fields,
                    5,
                    line_number,
                    "payload-slice expects id source offset length",
                )?;
                if plan.payloads.len() >= MAX_PAYLOADS {
                    return Err(parse_error("too many payloads"));
                }
                let id = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("invalid payload-slice id"))?
                    as u16;
                let source = number(fields[2], u16::MAX as u64)
                    .map_err(|_| parse_error("invalid payload-slice source"))?
                    as u16;
                let offset = number(fields[3], u32::MAX as u64)
                    .map_err(|_| parse_error("invalid payload-slice offset"))?
                    as usize;
                let length = number(fields[4], 65_533)
                    .map_err(|_| parse_error("invalid payload-slice length"))?
                    as usize;
                if id == 0 || length == 0 {
                    return Err(parse_error("payload-slice id and length must be positive"));
                }
                let source_bytes = plan
                    .payloads
                    .iter()
                    .find(|(payload_id, _)| *payload_id == source)
                    .map(|(_, bytes)| bytes)
                    .ok_or_else(|| parse_error("payload-slice source does not exist yet"))?;
                let end = offset
                    .checked_add(length)
                    .filter(|end| *end <= source_bytes.len())
                    .ok_or_else(|| parse_error("payload-slice exceeds its source"))?;
                plan.payloads.push((id, source_bytes[offset..end].to_vec()));
            }
            "wire" => {
                require_fields(fields, 2, line_number, "wire expects one profile")?;
                plan.wire_profile = match fields[1] {
                    "detect-tcp-v1" => 1,
                    "tcp-template-v1" => 2,
                    _ => return Err(parse_error("unknown wire profile")),
                };
                if plan.wire_profile == 2 && plan.minexec < 8 {
                    return Err(parse_error("tcp-template-v1 requires minexec=8"));
                }
            }
            "input" => {
                if fields.len() == 2 && fields[1] == "tls-sni" {
                    plan.input_tls = true;
                } else if fields.len() == 3 && fields[1] == "tcp-flags" {
                    let flags = tcp_flags_parse(fields[2])
                        .ok_or_else(|| parse_error("неверные флаги TCP"))?;
                    if plan.input_tcp_flags.replace(flags).is_some() {
                        return Err(parse_error("повторное условие TCP-флагов"));
                    }
                } else {
                    require_fields(
                        fields,
                        4,
                        line_number,
                        "input expects length, SNI offset, and SNI length",
                    )?;
                    let length = number(fields[1], u16::MAX as u64)
                        .map_err(|_| parse_error("invalid input length"))?
                        as u32;
                    let sni_off = number(fields[2], u32::MAX as u64)
                        .map_err(|_| parse_error("invalid input SNI offset"))?
                        as u32;
                    let sni_len = number(fields[3], u32::MAX as u64)
                        .map_err(|_| parse_error("invalid input SNI length"))?
                        as u32;
                    if length == 0 || sni_off > length || sni_len > length - sni_off {
                        return Err(parse_error("input SNI range is invalid"));
                    }
                    let mut value = Vec::with_capacity(12);
                    push_u32(&mut value, length);
                    push_u32(&mut value, sni_off);
                    push_u32(&mut value, sni_len);
                    plan.input = Some(value);
                }
            }
            "settle" | "segment" => {
                require_fields(
                    fields,
                    2,
                    line_number,
                    "settle/segment expects one positive number",
                )?;
                let value = number(fields[1], u32::MAX as u64)
                    .map_err(|_| parse_error("invalid settle/segment value"))?
                    as u32;
                if value == 0 || (fields[0] == "segment" && value > u16::MAX as u32) {
                    return Err(parse_error("settle/segment value is out of range"));
                }
                if fields[0] == "settle" {
                    plan.settle_us = value;
                } else {
                    plan.segment_size = value;
                }
            }
            "poison" => {
                if fields.len() < 2 || plan.poisons.len() >= MAX_POISONS {
                    return Err(parse_error("poison expects an id and optional flags"));
                }
                let id = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("poison id is out of range"))?
                    as u16;
                let mut ttl = 0_u8;
                let mut flags = 0_u8;
                let mut seq_shift = 0_i32;
                let mut autottl = None;
                let mut dataofs = None;
                let mut tcp_flags = None;
                let mut ack = None;
                let mut ack_corrupt = false;
                let mut ip_len = None;
                let mut tcp_window = None;
                for field in &fields[2..] {
                    if *field == "badsum" {
                        flags |= 1;
                    } else if *field == "tcpts" {
                        flags |= 2;
                    } else if *field == "ipidzero" {
                        flags |= 4;
                    } else if *field == "md5" {
                        flags |= 8;
                    } else if *field == "tsup" {
                        flags |= 1 << 4;
                    } else if let Some(value) = field.strip_prefix("autottl=") {
                        if autottl.is_some() {
                            return Err(parse_error("autottl may be specified only once"));
                        }
                        autottl = Some(
                            parse_autottl(value)
                                .ok_or_else(|| parse_error("autottl must be delta,min-max"))?,
                        );
                    } else if let Some(value) = field.strip_prefix("ttl=") {
                        ttl = number(value, u8::MAX as u64)
                            .map_err(|_| parse_error("ttl is out of range"))?
                            as u8;
                    } else if let Some(value) = field.strip_prefix("seqshift=") {
                        seq_shift = value
                            .parse::<i32>()
                            .map_err(|_| parse_error("seqshift is outside int32"))?;
                    } else if let Some(value) = field.strip_prefix("dataofs=") {
                        if dataofs.is_some() {
                            return Err(parse_error("dataofs may be specified only once"));
                        }
                        let value = number(value, 15)
                            .map_err(|_| parse_error("dataofs must be 1..15"))?
                            as u8;
                        if value == 0 {
                            return Err(parse_error(
                                "dataofs=0 не выражается: R2OP использует 0 как «не менять»",
                            ));
                        }
                        dataofs = Some(value);
                    } else if let Some(value) = field.strip_prefix("tcp_flags=") {
                        if tcp_flags.is_some() {
                            return Err(parse_error("tcp_flags may be specified only once"));
                        }
                        tcp_flags =
                            Some(tcp_flags_parse(value).ok_or_else(|| {
                                parse_error("tcp_flags must be letters or 0..511")
                            })?);
                    } else if let Some(value) = field.strip_prefix("ack=") {
                        if ack.is_some() || ack_corrupt {
                            return Err(parse_error("ack may be specified only once"));
                        }
                        if value == "corrupt" {
                            ack_corrupt = true;
                        } else {
                            ack = Some(
                                value
                                    .parse::<u32>()
                                    .map_err(|_| parse_error("ack is outside uint32"))?,
                            );
                        }
                    } else if let Some(value) = field.strip_prefix("ip_len=") {
                        if ip_len.is_some() {
                            return Err(parse_error("ip_len may be specified only once"));
                        }
                        ip_len = Some(
                            number(value, u16::MAX as u64)
                                .map_err(|_| parse_error("ip_len is outside uint16"))?
                                as u16,
                        );
                    } else if let Some(value) = field.strip_prefix("window=") {
                        if tcp_window.is_some() {
                            return Err(parse_error("window may be specified only once"));
                        }
                        tcp_window = Some(
                            number(value, u16::MAX as u64)
                                .map_err(|_| parse_error("window is outside uint16"))?
                                as u16,
                        );
                    } else {
                        return Err(parse_error("unknown poison flag"));
                    }
                }
                let mut value = Vec::with_capacity(8);
                push_u16(&mut value, id);
                value.push(ttl);
                value.push(flags);
                push_u32(&mut value, seq_shift as u32);
                plan.poisons.push(value);
                if let Some(dataofs) = dataofs {
                    if plan.minexec < 13 {
                        return Err(parse_error("dataofs requires minexec=13"));
                    }
                    plan.poison_fields
                        .push(vec![(id >> 8) as u8, id as u8, dataofs]);
                }
                if tcp_flags.is_some()
                    || ack.is_some()
                    || ack_corrupt
                    || ip_len.is_some()
                    || tcp_window.is_some()
                {
                    if plan.minexec < 14 {
                        return Err(parse_error("поля TCP require minexec=14"));
                    }
                    let mut mask = 0_u8;
                    let mut value = Vec::with_capacity(13);
                    push_u16(&mut value, id);
                    value.push(0);
                    if let Some(flags) = tcp_flags {
                        mask |= 1;
                        push_u16(&mut value, flags);
                    }
                    if let Some(ack) = ack {
                        mask |= 2;
                        push_u32(&mut value, ack);
                    }
                    if ack_corrupt {
                        mask |= 4;
                    }
                    if let Some(ip_len) = ip_len {
                        mask |= 8;
                        push_u16(&mut value, ip_len);
                    }
                    if let Some(window) = tcp_window {
                        mask |= 16;
                        push_u16(&mut value, window);
                    }
                    value[2] = mask;
                    plan.poison_tcp.push(value);
                }
                if let Some([delta, min, max]) = autottl {
                    let mut value = Vec::with_capacity(5);
                    push_u16(&mut value, id);
                    value.extend_from_slice(&[delta, min, max]);
                    plan.autottls.push(value);
                }
            }
            "split" => {
                require_fields(fields, 3, line_number, "split expects an anchor and offset")?;
                if plan.splits.len() >= MAX_SPLITS {
                    return Err(parse_error("too many splits"));
                }
                let anchor =
                    anchor(fields[1]).ok_or_else(|| parse_error("unknown split anchor"))?;
                let offset = fields[2]
                    .parse::<i16>()
                    .map_err(|_| parse_error("split offset is outside int16"))?;
                let mut value = Vec::with_capacity(4);
                push_u16(&mut value, anchor);
                push_u16(&mut value, offset as u16);
                plan.splits.push(value);
            }
            "oob" => {
                require_fields(fields, 3, line_number, "oob expects an anchor and one byte")?;
                if plan.oob.is_some() {
                    return Err(parse_error("duplicate oob directive"));
                }
                let anchor = anchor(fields[1]).ok_or_else(|| parse_error("unknown oob anchor"))?;
                let byte = hex(fields[2]).map_err(|_| parse_error("oob requires one hex byte"))?;
                if byte.len() != 1 {
                    return Err(parse_error("oob requires one hex byte"));
                }
                let mut value = Vec::with_capacity(3);
                push_u16(&mut value, anchor);
                value.push(byte[0]);
                plan.oob = Some(value);
            }
            "fake" => {
                if !(6..=7).contains(&fields.len()) || plan.fakes.len() >= MAX_FAKES {
                    return Err(parse_error(
                        "fake expects payload, poison, repeats, gap_us and place",
                    ));
                }
                let payload = kv_number(fields[1], "payload", u16::MAX as u64)
                    .map_err(|_| parse_error("fake requires payload="))?
                    as u16;
                let poison = kv_number(fields[2], "poison", u16::MAX as u64)
                    .map_err(|_| parse_error("fake requires poison="))?
                    as u16;
                let repeats = kv_number(fields[3], "repeats", u8::MAX as u64)
                    .map_err(|_| parse_error("fake requires repeats="))?
                    as u8;
                let gap = kv_number(fields[4], "gap_us", u32::MAX as u64)
                    .map_err(|_| parse_error("fake requires gap_us="))?
                    as u32;
                let placement = match fields[5] {
                    "place=before" => 0,
                    "place=between" => 1,
                    "place=after" => 2,
                    _ => return Err(parse_error("unknown fake placement")),
                };
                if placement == 2 && plan.minexec < 14 {
                    return Err(parse_error("place=after requires minexec=14"));
                }
                let tls_mod = if fields.len() == 7 {
                    if plan.minexec < 8 {
                        return Err(parse_error("tlsmod requires minexec=8"));
                    }
                    match fields[6] {
                        "tlsmod=rnd,dupsid" => 3,
                        "tlsmod=rnd" => 1,
                        "tlsmod=dupsid" => 2,
                        _ => return Err(parse_error("unknown tlsmod")),
                    }
                } else {
                    0
                };
                let mut value = Vec::with_capacity(11);
                push_u16(&mut value, payload);
                push_u16(&mut value, poison);
                value.push(repeats);
                value.push(placement);
                push_u32(&mut value, gap);
                if tls_mod != 0 {
                    value.push(tls_mod);
                }
                plan.fakes.push(value);
            }
            "seqovl" => {
                require_fields(
                    fields,
                    3,
                    line_number,
                    "seqovl expects payload= and poison=",
                )?;
                if plan.seqovls.len() >= MAX_SEQOVLS {
                    return Err(parse_error("too many sequence overlays"));
                }
                let payload = kv_number(fields[1], "payload", u16::MAX as u64)
                    .map_err(|_| parse_error("seqovl requires payload="))?
                    as u16;
                let poison = kv_number(fields[2], "poison", u16::MAX as u64)
                    .map_err(|_| parse_error("seqovl requires poison="))?
                    as u16;
                let mut value = Vec::with_capacity(4);
                push_u16(&mut value, payload);
                push_u16(&mut value, poison);
                plan.seqovls.push(value);
            }
            "order" => {
                require_fields(fields, 2, line_number, "order expects one value")?;
                if plan.order_seen && (plan.permutation.is_some() || fields[1].contains(',')) {
                    return Err(parse_error("duplicate TCP order"));
                }
                plan.order_seen = true;
                plan.order = match fields[1] {
                    "forward" => 0,
                    "reverse" => 1,
                    word if word.contains(',') => {
                        plan.permutation = Some(
                            word.split(',')
                                .map(|part| {
                                    number(part, crate::plan::TCP_ORDER_MAX_PARTS as u64)
                                        .map(|index| index as u8)
                                        .map_err(|_| parse_error("invalid TCP order index"))
                                })
                                .collect::<Result<Vec<_>, _>>()?,
                        );
                        0
                    }
                    _ => return Err(parse_error("unknown order")),
                };
            }
            "scope" => {
                require_fields(fields, 3, line_number, "scope expects endpoint and SNI")?;
                let endpoint: std::net::SocketAddr = fields[1]
                    .parse()
                    .map_err(|_| parse_error("invalid TCP order endpoint"))?;
                let host = normalize_domain(fields[2])
                    .map_err(|_| parse_error("invalid TCP order SNI"))?;
                if endpoint.to_string() != fields[1]
                    || host != fields[2]
                    || matches!(endpoint, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0)
                    || plan.order_scope.replace((endpoint, host)).is_some()
                {
                    return Err(parse_error("invalid or duplicate TCP order scope"));
                }
            }
            "tls-record-split" => {
                require_fields(
                    fields,
                    2,
                    line_number,
                    "tls-record-split expects a tail length",
                )?;
                let tail = number(fields[1], 4096)
                    .map_err(|_| parse_error("invalid TLS record tail length"))?
                    as u16;
                if tail == 0 || plan.record_split.replace(tail).is_some() {
                    return Err(parse_error("invalid or duplicate TLS record tail length"));
                }
            }
            "pace" | "delay" => {
                require_fields(
                    fields,
                    2,
                    line_number,
                    "pace/delay expects one positive number",
                )?;
                let value = number(fields[1], u32::MAX as u64)
                    .map_err(|_| parse_error("invalid pace/delay value"))?
                    as u32;
                if value == 0 {
                    return Err(parse_error("pace/delay must be positive"));
                }
                if fields[0] == "pace" {
                    plan.pace_us = value;
                } else {
                    plan.delay_us = value;
                }
            }
            "ipfrag" | "quicsplit" | "quicdeny" => {
                require_fields(fields, 2, line_number, "directive expects one numeric form")?;
                match fields[0] {
                    "ipfrag" => {
                        let value = number(fields[1], 4)
                            .map_err(|_| parse_error("ipfrag form must be 1..4"))?
                            as u8;
                        if value == 0 || plan.ipfrag != 0 {
                            return Err(parse_error("ipfrag form must be 1..4 and unique"));
                        }
                        plan.ipfrag = value;
                    }
                    "quicsplit" => {
                        if fields[1] != "1" || plan.qsplit != 0 {
                            return Err(parse_error("quicsplit form must be 1 and unique"));
                        }
                        plan.qsplit = 1;
                    }
                    _ => {
                        if fields[1] != "1" || plan.qdeny != 0 {
                            return Err(parse_error("quicdeny form must be 1 and unique"));
                        }
                        plan.qdeny = 1;
                    }
                }
            }
            "udplen" => {
                require_fields(fields, 2, line_number, "udplen expects one positive number")?;
                let value = number(fields[1], u16::MAX as u64)
                    .map_err(|_| parse_error("udplen must be 1..65535"))?
                    as u16;
                if value == 0 || plan.udplen != 0 {
                    return Err(parse_error("udplen must be 1..65535 and unique"));
                }
                plan.udplen = value;
            }
            "guard" => {
                require_fields(fields, 2, line_number, "guard expects one value")?;
                if fields[1] != "rst_alien" {
                    return Err(parse_error("unknown guard"));
                }
                plan.guards |= 1;
            }
            _ => return Err(parse_error(&format!("unknown directive {}", fields[0]))),
        }
    }

    if !plan.header_seen {
        return Err("missing r2o-plan or d2k-plan header".into());
    }
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(&PLAN_MAGIC);
    push_u16(&mut bytes, plan.schema);
    push_u16(&mut bytes, plan.minexec);
    push_u16(&mut bytes, 0);
    let count_offset = bytes.len();
    push_u16(&mut bytes, 0);

    let mut record_count = 0;
    let mut record = |kind, parts: &[&[u8]]| -> Result<(), String> {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let length = u16::try_from(length).map_err(|_| "plan record exceeds 65535 bytes")?;
        push_u16(&mut bytes, kind);
        push_u16(&mut bytes, length);
        for part in parts {
            bytes.extend_from_slice(part);
        }
        record_count += 1;
        Ok(())
    };
    record(REC_ID, &[&plan.id])?;
    record(REC_PROTO, &[&[plan.transport, plan.proto]])?;
    for (id, payload) in plan.payloads {
        record(REC_PAYLOAD, &[&id.to_be_bytes(), &payload])?;
    }
    let mut autottls = plan.autottls;
    let mut poison_fields = plan.poison_fields;
    let mut poison_tcp = plan.poison_tcp;
    for poison in plan.poisons {
        let poison_id = poison.get(..2).ok_or("invalid poison record")?;
        record(REC_POISON, &[&poison])?;
        for (kind, records) in [
            (REC_POISON_FIELDS, &mut poison_fields),
            (REC_POISON_TCP, &mut poison_tcp),
            (REC_AUTOTTL, &mut autottls),
        ] {
            if let Some(index) = records
                .iter()
                .position(|value| value.get(..2) == Some(poison_id))
            {
                record(kind, &[&records.remove(index)])?;
            }
        }
    }
    for (kind, records) in [
        (REC_SPLIT, plan.splits),
        (REC_FAKE, plan.fakes),
        (REC_SEQOVL, plan.seqovls),
    ] {
        for value in records {
            record(kind, &[&value])?;
        }
    }
    record(REC_ORDER, &[&[plan.order]])?;
    match (plan.permutation, plan.record_split, plan.order_scope) {
        (Some(segments), None, Some((endpoint, host))) => {
            let order = TcpOrder {
                segments,
                endpoint,
                host,
            };
            record(REC_TCP_ORDER, &[&order.record()])?;
        }
        (None, Some(tail), Some((endpoint, host))) => {
            let split = TlsRecordSplit {
                tail,
                endpoint,
                host,
            };
            record(REC_TLS_RECORD_SPLIT, &[&split.record()])?;
        }
        (None, None, None) => {}
        _ => return Err("TCP permutation or TLS record split requires endpoint scope".into()),
    }
    if plan.pace_us != 0 {
        record(REC_PACE, &[&plan.pace_us.to_be_bytes()])?;
    }
    if let Some(input) = plan.input {
        record(REC_INPUT, &[&input])?;
    }
    if plan.settle_us != 0 {
        record(REC_SETTLE, &[&plan.settle_us.to_be_bytes()])?;
    }
    if plan.segment_size != 0 {
        record(REC_SEGMENT, &[&plan.segment_size.to_be_bytes()])?;
    }
    if plan.input_tls {
        record(REC_INPUT_TLS, &[])?;
    }
    if let Some(flags) = plan.input_tcp_flags {
        record(REC_INPUT_TCP_FLAGS, &[&flags.to_be_bytes()])?;
    }
    if plan.delay_us != 0 {
        record(REC_DELAY, &[&plan.delay_us.to_be_bytes()])?;
    }
    if plan.wire_profile != 0 {
        record(REC_WIRE, &[&[plan.wire_profile]])?;
    }
    if plan.ipfrag != 0 {
        record(REC_IPFRAG, &[&[plan.ipfrag]])?;
    }
    if plan.udplen != 0 {
        record(REC_UDPLEN, &[&plan.udplen.to_be_bytes()])?;
    }
    if plan.qsplit != 0 {
        record(REC_QSPLIT, &[&[plan.qsplit]])?;
    }
    if plan.qdeny != 0 {
        record(REC_QDENY, &[&[plan.qdeny]])?;
    }
    if let Some(oob) = plan.oob {
        record(REC_OOB, &[&oob])?;
    }
    if plan.guards != 0 {
        record(REC_GUARD, &[&[plan.guards]])?;
    }

    let record_count = u16::try_from(record_count).map_err(|_| "too many plan records")?;
    bytes[count_offset..count_offset + 2].copy_from_slice(&record_count.to_be_bytes());
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(format!("compiled plan exceeds {MAX_PLAN_BYTES} bytes"));
    }
    let plan =
        Plan::parse(&bytes).map_err(|error| format!("compiled R2OP plan rejected: {error}"))?;
    Ok(CompiledPlan {
        records: bytes,
        plan,
    })
}

fn require_fields(
    fields: &[&str],
    expected: usize,
    line: usize,
    message: &str,
) -> Result<(), String> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(format!("line {line}: {message}"))
    }
}

fn number(value: &str, maximum: u64) -> Result<u64, ()> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let parsed = value.parse::<u64>().map_err(|_| ())?;
    (parsed <= maximum).then_some(parsed).ok_or(())
}

fn parse_autottl(value: &str) -> Option<[u8; 3]> {
    let (delta, range) = value.split_once(',')?;
    let (min, max) = range.split_once('-')?;
    let delta = delta.parse::<i8>().ok()? as u8;
    let min = u8::try_from(number(min, u8::MAX.into()).ok()?).ok()?;
    let max = u8::try_from(number(max, u8::MAX.into()).ok()?).ok()?;
    (max == 0 || min <= max).then_some([delta, min, max])
}

fn kv_number(value: &str, key: &str, maximum: u64) -> Result<u64, ()> {
    let (actual_key, actual_value) = value.split_once('=').ok_or(())?;
    if actual_key != key {
        return Err(());
    }
    number(actual_value, maximum)
}

fn hex(value: &str) -> Result<Vec<u8>, ()> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(());
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(());
    }
    for pair in pairs {
        let high = hex_nibble(pair[0]).ok_or(())?;
        let low = hex_nibble(pair[1]).ok_or(())?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn base64(value: &str) -> Result<Vec<u8>, ()> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(());
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(());
    }
    for (index, chunk) in chunks.iter().enumerate() {
        let final_chunk = index + 1 == bytes.len() / 4;
        let a = base64_value(chunk[0]).ok_or(())?;
        let b = base64_value(chunk[1]).ok_or(())?;
        output.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !final_chunk || chunk[3] != b'=' || b & 15 != 0 {
                return Err(());
            }
            continue;
        }
        let c = base64_value(chunk[2]).ok_or(())?;
        output.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !final_chunk || c & 3 != 0 {
                return Err(());
            }
            continue;
        }
        let d = base64_value(chunk[3]).ok_or(())?;
        output.push((c << 6) | d);
    }
    Ok(output)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn anchor(value: &str) -> Option<u16> {
    match value {
        "payload_start" => Some(0),
        "sni_start" => Some(1),
        "sni_end" => Some(2),
        "hello_middle" => Some(3),
        "record_end" => Some(4),
        "sni_middle" => Some(5),
        _ => None,
    }
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

/// Разбор TCP-флагов в тексте плана: число 0..=511 или буквы FSRPAUECN.
/// Повторяет `tcp_flags_parse` классификатора, чтобы компилятор планов не
/// зависел от контроллера.
fn tcp_flags_parse(text: &str) -> Option<u16> {
    if let Some(value) = parse_i64_c(text) {
        if !(0..=0x1ff).contains(&value) {
            return None;
        }
        return Some(value as u16);
    }
    const LETTERS: &str = "FSRPAUECN";
    let mut flags = 0u16;
    for byte in text.bytes() {
        let index = LETTERS.bytes().position(|letter| letter == byte)?;
        flags |= 1 << index;
    }
    Some(flags)
}

fn parse_i64_c(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let start = index;
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
        index += 1;
    }
    let digits = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == digits || index != bytes.len() {
        return None;
    }
    text[start..].parse::<i64>().ok()
}

/// Строгая нормализация имени для `scope`: ASCII, нижний регистр, без
/// IP-литералов. Повторяет `domain::normalize` контроллера.
fn normalize_domain(name: &str) -> Result<String, &'static str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err("domain name length is invalid");
    }
    let mut label_len = 0;
    let mut has_non_digit = false;
    let mut previous = None;
    let mut normalized = String::with_capacity(name.len());
    for byte in name.bytes() {
        let byte = byte.to_ascii_lowercase();
        match byte {
            b'.' => {
                if label_len == 0 || previous == Some(b'-') {
                    return Err("domain name contains an invalid label");
                }
                label_len = 0;
                previous = Some(byte);
                normalized.push('.');
            }
            b'a'..=b'z' | b'0'..=b'9' | b'-' => {
                if label_len == 0 && byte == b'-' {
                    return Err("domain label starts with a hyphen");
                }
                label_len += 1;
                if label_len > 63 {
                    return Err("domain label exceeds 63 bytes");
                }
                has_non_digit |= !byte.is_ascii_digit();
                previous = Some(byte);
                normalized.push(char::from(byte));
            }
            _ => return Err("domain name must contain only ASCII DNS characters"),
        }
    }
    if label_len == 0 || previous == Some(b'-') {
        return Err("domain name contains an invalid final label");
    }
    if !has_non_digit {
        return Err("numeric IP literals are not domain names");
    }
    Ok(normalized)
}

#[cfg(test)]
mod hex_decode_tests {
    use super::hex;

    fn hex_text(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn hex_decode_matches_c_for_even_inputs() {
        // C `hex_decode` (`core/link.c:144-159`): пары hex-цифр, ошибка на
        // недопустимом символе/переполнении. C-оракул —
        // `scripts/r2o-hex-decode-differential.sh`; чётность и предел
        // буфера там отдельно оговорены.
        let cases = [
            ("empty", ""),
            ("one", "00"),
            ("mixed", "0aFf"),
            ("invalid_high", "g0"),
            ("invalid_low", "0g"),
            ("cap_exact", "0011"),
        ];
        let mut output = String::new();
        for (label, text) in cases {
            match hex(text) {
                Ok(bytes) => output.push_str(&format!("{label}\trc=0\thex={}\n", hex_text(&bytes))),
                Err(()) => output.push_str(&format!("{label}\trc=-1\thex=-\n")),
            }
        }
        if let Ok(path) = std::env::var("R2O_HEX_DECODE_DIFF_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}

#[cfg(test)]
mod big_endian_tests {
    use super::{push_u16, push_u32};

    #[test]
    fn push_u16_and_push_u32_match_c_wr16be_wr32be() {
        // C `wr16be`: p[0]=v>>8, p[1]=v.
        let mut bytes = Vec::new();
        for value in [0u16, 1, 0x1234, u16::MAX] {
            push_u16(&mut bytes, value);
        }
        assert_eq!(bytes, [0x00, 0x00, 0x00, 0x01, 0x12, 0x34, 0xff, 0xff]);

        // C `wr32be`: p[0]=v>>24 … p[3]=v.
        let mut bytes = Vec::new();
        for value in [0u32, 1, 0x1234_5678, u32::MAX] {
            push_u32(&mut bytes, value);
        }
        assert_eq!(
            bytes,
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78, 0xff, 0xff,
                0xff, 0xff
            ]
        );
    }
}

#[cfg(test)]
mod dataofs_tests {
    use super::compile_text;
    use crate::plan::Plan;

    #[test]
    fn dataofs_compiles_and_is_read_back() {
        let text = "r2o-plan 1 13\n\
                    id 00000000000000000000000000000000\n\
                    proto tcp tls\n\
                    payload 1 0f0f\n\
                    poison 1 badsum dataofs=10\n\
                    fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n";
        let bytes = compile_text(text).expect("compile");
        let plan = Plan::parse(&bytes).expect("parse");
        assert_eq!(plan.poisons[0].dataofs, Some(10));
        assert_eq!(plan.poisons[0].flags, 1);
    }

    #[test]
    fn dataofs_rejects_out_of_range_and_old_minexec() {
        let bad_value = "r2o-plan 1 13\nid 00000000000000000000000000000000\nproto tcp tls\npoison 1 dataofs=16\n";
        assert!(compile_text(bad_value).is_err());
        let zero_is_not_a_noop = "r2o-plan 1 13\nid 00000000000000000000000000000000\nproto tcp tls\npoison 1 dataofs=0\n";
        assert!(compile_text(zero_is_not_a_noop).is_err());

        let old_exec = "r2o-plan 1 12\nid 00000000000000000000000000000000\nproto tcp tls\npoison 1 dataofs=10\n";
        assert!(compile_text(old_exec).is_err());
    }
}

#[cfg(test)]
mod tcp_fields_tests {
    use super::compile_text;
    use crate::plan::Plan;

    fn text(poison: &str) -> String {
        format!(
            "r2o-plan 1 14\n\
             id 00000000000000000000000000000000\n\
             proto tcp tls\n\
             payload 1 0f0f\n\
             poison 1 badsum {poison}\n\
             fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n"
        )
    }

    #[test]
    fn flags_ack_ip_len_and_window_compile_and_are_read_back() {
        let bytes = compile_text(&text(
            "tcp_flags=FRAPUN ack=287454020 ip_len=4660 window=258",
        ))
        .expect("compile");
        let plan = Plan::parse(&bytes).expect("parse");
        let poison = plan.poisons[0];
        assert_eq!(poison.tcp_flags, Some(0x013d));
        assert_eq!(poison.ack, Some(0x1122_3344));
        assert!(!poison.ack_corrupt);
        assert_eq!(poison.ip_len, Some(0x1234));
        assert_eq!(poison.tcp_window, Some(0x0102));
    }

    #[test]
    fn ack_corrupt_is_read_as_corrupt() {
        let bytes = compile_text(&text("ack=corrupt")).expect("compile");
        let plan = Plan::parse(&bytes).expect("parse");
        assert_eq!(plan.poisons[0].ack, None);
        assert!(plan.poisons[0].ack_corrupt);
    }

    #[test]
    fn tcp_fields_require_minexec_14_and_valid_values() {
        let mut old_exec = text("tcp_flags=PA");
        old_exec = old_exec.replacen("r2o-plan 1 14", "r2o-plan 1 13", 1);
        assert!(compile_text(&old_exec).is_err());
        assert!(compile_text(&text("tcp_flags=X")).is_err());
        assert!(compile_text(&text("tcp_flags=512")).is_err());
        assert!(compile_text(&text("ack=1 ack=2")).is_err());
        assert!(compile_text(&text("window=65536")).is_err());
    }
}

#[cfg(test)]
mod fake_placement_tests {
    use super::compile_text;
    use crate::plan::Plan;

    fn text(minexec: u16, placement: &str) -> String {
        format!(
            "r2o-plan 1 {minexec}\n\
             id 00000000000000000000000000000000\n\
             proto tcp tls\n\
             payload 1 1603010005\n\
             poison 1 badsum\n\
             fake payload=1 poison=1 repeats=1 gap_us=0 place={placement}\n"
        )
    }

    #[test]
    fn place_after_compiles_with_minexec_14() {
        let bytes = compile_text(&text(14, "after")).expect("compile");
        let plan = Plan::parse(&bytes).expect("parse");
        assert_eq!(plan.fakes[0].placement, 2);
    }

    #[test]
    fn place_after_rejects_old_minexec() {
        assert!(compile_text(&text(13, "after")).is_err());
        assert!(compile_text(&text(14, "sideways")).is_err());
    }
}
