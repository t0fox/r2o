//! Компактное представление существующего исполняемого плана.
//!
//! Текст плана остаётся источником исполняемой конфигурации. Подробная
//! модель описывает состав плана без копирования полезной нагрузки.
//! В ограниченной истории остаётся 16-битный тег.

mod parameters;

pub(crate) use parameters::{Anchor, compatible_profile};
pub use parameters::{Order, PlanParameters};

use super::outcomes::PlanFamily;
use crate::plan_text::{
    MAX_DIRECTIVES, MAX_FAKES, MAX_LINE_BYTES, MAX_PAYLOADS, MAX_POISONS, MAX_SPLITS, anchor,
};
use serde::Serialize;

pub const SCHEMA: u8 = 2;
const TAG_VERSION: u16 = 1;

pub const FLAG_SPLIT: u16 = 1 << 0;
pub const FLAG_PAD64: u16 = 1 << 1;
pub const FLAG_FAKE: u16 = 1 << 2;
pub const FLAG_SEQOVL: u16 = 1 << 3;
pub const FLAG_ORDER: u16 = 1 << 4;
pub const FLAG_QUIC_SPLIT: u16 = 1 << 5;
pub const FLAG_QUIC_DENY: u16 = 1 << 6;
pub const FLAG_PAYLOAD_SLICE: u16 = 1 << 7;
pub const FLAG_SCOPED: u16 = 1 << 8;
pub const FLAG_GUARD: u16 = 1 << 9;
pub const FLAG_OOB: u16 = 1 << 10;
pub const FLAG_IPFRAG: u16 = 1 << 11;
pub const FLAG_UDPLEN: u16 = 1 << 12;
pub const FLAG_COMPOSITE: u16 = 1 << 13;
pub const FLAG_RAW: u16 = 1 << 14;
pub const FLAG_POISON: u16 = 1 << 15;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Pad64Model {
    pub block: u16,
    pub length: u16,
    pub fill: u8,
    pub prefix: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct FakeModel {
    pub payload: u16,
    pub poison: u16,
    pub repeats: u8,
    pub gap_us: u32,
    pub place: String,
    pub tls_mod: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SeqOvlModel {
    pub payload: u16,
    pub poison: u16,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct PlanModel<'a> {
    pub schema: u8,
    pub family: PlanFamily,
    pub transport: u8,
    pub flags: u16,
    pub split_count: u8,
    pub pad64_count: u8,
    pub fake_count: u8,
    pub poison_count: u8,
    pub seqovl_count: u8,
    pub segment: u16,
    pub pace_us: u32,
    pub settle_us: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_us: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_mode: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_length: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<PlanScope<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pad64: Option<Pad64Model>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake: Option<FakeModel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seqovl: Option<SeqOvlModel>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<PlanComponent<'a>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlanScope<'a> {
    pub endpoint: &'a str,
    pub host: &'a str,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanComponent<'a> {
    Split {
        anchor: &'a str,
        offset: i16,
    },
    Pad64(Pad64Model),
    Fake(FakeModel),
    Poison {
        id: u16,
        options: Vec<&'a str>,
    },
    PayloadSlice {
        id: u16,
        source: u16,
        offset: u32,
        length: u16,
    },
}

impl<'a> PlanModel<'a> {
    /// Подробное описание сохранённого плана для `/api/status`.
    pub fn from_text(text: &'a str) -> Self {
        Self::parse::<true>(text)
    }

    pub(crate) fn from_catalog_text(text: &'a str, proto: &str) -> Self {
        let mut model = Self::from_text(text);
        model.family = Self::catalog_protocol_family(proto).unwrap_or(model.family);
        model
    }

    pub(crate) fn catalog_family(text: &str, proto: &str) -> PlanFamily {
        Self::catalog_protocol_family(proto).unwrap_or_else(|| PlanFamily::classify(text))
    }

    fn catalog_protocol_family(proto: &str) -> Option<PlanFamily> {
        // Протокол каталога описывает назначение адресного плана DNS.
        // Его текст сохраняет разрез TCP или фрагментацию UDP.
        (proto == "dns").then_some(PlanFamily::Dns)
    }

    /// Тег семейства и состава для истории без выделения памяти.
    pub fn tag_from_text(text: &'a str) -> u16 {
        Self::compact(text).tag()
    }

    pub(super) fn compact(text: &'a str) -> Self {
        Self::parse::<false>(text)
    }

    /// Тег сохраняет семейство и признаки состава после удаления плана.
    pub fn tag(&self) -> u16 {
        let family = self.family as u16;
        let flags = u16::from(self.pad64_count > 0)
            | (u16::from(self.fake_count > 0 || self.poison_count > 0) << 1)
            | (u16::from(self.seqovl_count > 0) << 2)
            | (u16::from(self.flags & FLAG_ORDER != 0) << 3)
            | (u16::from(self.flags & FLAG_QUIC_SPLIT != 0) << 4)
            | (u16::from(self.family == PlanFamily::Raw) << 5)
            | (u16::from(self.flags & FLAG_COMPOSITE != 0) << 6);
        (family & 0x0f)
            | ((TAG_VERSION & 0x03) << 4)
            | ((self.split_count.min(7) as u16) << 6)
            | ((flags & 0x7f) << 9)
    }

    fn parse<const DETAILED: bool>(text: &'a str) -> Self {
        let mut model = Self {
            schema: SCHEMA,
            family: PlanFamily::classify(text),
            transport: 6,
            ..Self::default()
        };
        let mut payloads = 0_u8;
        for raw in text.lines() {
            let details = DETAILED && raw.len() <= MAX_LINE_BYTES;
            let mut parts = raw.split_whitespace();
            let Some(head) = parts.next() else {
                continue;
            };
            match head {
                "proto" => {
                    if parts.any(|value| matches!(value, "udp" | "quic")) {
                        model.transport = 17;
                    }
                }
                "segment" => model.segment = parse_u16(parts.next()),
                "pace" => model.pace_us = parse_u32(parts.next()),
                "settle" => model.settle_us = parse_u32(parts.next()),
                "delay" if details => model.delay_us = parts.next().and_then(|v| v.parse().ok()),
                "split" => {
                    model.split_count = model.split_count.saturating_add(1);
                    model.flags |= FLAG_SPLIT;
                    if details
                        && usize::from(model.split_count) <= MAX_SPLITS
                        && let Some(point) = parts.next()
                        && anchor(point).is_some()
                        && let Some(offset) =
                            parts.next().and_then(|value| value.parse::<i16>().ok())
                    {
                        model.components.push(PlanComponent::Split {
                            anchor: point,
                            offset,
                        });
                    }
                }
                "order" => {
                    model.flags |= FLAG_ORDER;
                    if details && let Some(order) = parts.next() {
                        let end = order.floor_char_boundary(order.len().min(32));
                        model.order = Some(order[..end].to_owned());
                    }
                }
                "payload" if details => payloads = payloads.saturating_add(1),
                "payload-pad64" | "payload-pad" => {
                    model.pad64_count = model.pad64_count.saturating_add(1);
                    model.flags |= FLAG_PAD64;
                    if details {
                        payloads = payloads.saturating_add(1);
                    }
                    if details && usize::from(payloads) <= MAX_PAYLOADS {
                        let pad = Pad64Model {
                            block: parse_u16(parts.next()),
                            length: parse_u16(parts.next()),
                            fill: parse_u8(parts.next()),
                            prefix: parts.next().is_some(),
                        };
                        if model.pad64.is_none() {
                            model.pad64 = Some(pad);
                        } else {
                            model.components.push(PlanComponent::Pad64(pad));
                        }
                    }
                }
                "fake" => {
                    model.fake_count = model.fake_count.saturating_add(1);
                    model.flags |= FLAG_FAKE;
                    if details && usize::from(model.fake_count) <= MAX_FAKES {
                        let fake = parse_fake(parts);
                        if model.fake.is_none() {
                            model.fake = Some(fake);
                        } else {
                            model.components.push(PlanComponent::Fake(fake));
                        }
                    }
                }
                "poison" => {
                    model.poison_count = model.poison_count.saturating_add(1);
                    model.flags |= FLAG_POISON;
                    if details
                        && usize::from(model.poison_count) <= MAX_POISONS
                        && let Some(id) = parts.next().and_then(|value| value.parse::<u16>().ok())
                    {
                        model.components.push(PlanComponent::Poison {
                            id,
                            options: parts.take(MAX_DIRECTIVES - 2).collect(),
                        });
                    }
                }
                "seqovl" => {
                    model.seqovl_count = model.seqovl_count.saturating_add(1);
                    model.flags |= FLAG_SEQOVL;
                    if details && model.seqovl.is_none() {
                        model.seqovl = Some(parse_seqovl(parts));
                    }
                }
                "payload-slice" => {
                    model.flags |= FLAG_PAYLOAD_SLICE;
                    if details {
                        payloads = payloads.saturating_add(1);
                        if usize::from(payloads) <= MAX_PAYLOADS {
                            model.components.push(PlanComponent::PayloadSlice {
                                id: parse_u16(parts.next()),
                                source: parse_u16(parts.next()),
                                offset: parse_u32(parts.next()),
                                length: parse_u16(parts.next()),
                            });
                        }
                    }
                }
                "scope" => {
                    model.flags |= FLAG_SCOPED;
                    if details && let (Some(endpoint), Some(host)) = (parts.next(), parts.next()) {
                        model.scope = Some(PlanScope { endpoint, host });
                    }
                }
                "guard" => model.flags |= FLAG_GUARD,
                "oob" => model.flags |= FLAG_OOB,
                "ipfrag" => {
                    model.flags |= FLAG_IPFRAG;
                    if details {
                        model.fragment_mode = parts.next().and_then(|v| v.parse().ok());
                    }
                }
                "udplen" => {
                    model.flags |= FLAG_UDPLEN;
                    if details {
                        model.udp_length = parts.next().and_then(|v| v.parse().ok());
                    }
                }
                "quicsplit" => model.flags |= FLAG_QUIC_SPLIT,
                "quicdeny" => model.flags |= FLAG_QUIC_DENY,
                _ => {}
            }
        }
        let kinds = u8::from(model.split_count > 0)
            + u8::from(model.pad64_count > 0)
            + u8::from(model.fake_count > 0 || model.poison_count > 0)
            + u8::from(model.seqovl_count > 0);
        if kinds > 1
            || model.split_count > 1
            || model.pad64_count > 1
            || model.fake_count > 1
            || model.poison_count > 1
            || model.seqovl_count > 1
        {
            model.flags |= FLAG_COMPOSITE;
        }
        if model.family == PlanFamily::Raw {
            model.flags |= FLAG_RAW;
        }
        if model.family == PlanFamily::Quic {
            model.transport = 17;
        }
        model
    }
}

/// Неполное описание из тега истории для диагностики.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct DecodedModel {
    pub family: PlanFamily,
    pub flags: u16,
    pub partial: bool,
    pub schema: u8,
    pub split_count: u8,
}

pub fn decode_tag(tag: u16) -> Option<DecodedModel> {
    if tag == 0 {
        return None;
    }
    let version = (tag >> 4) & 0x03;
    if version != TAG_VERSION {
        return None;
    }
    let family = PlanFamily::from_code(tag & 0x0f)?;
    let encoded_flags = (tag >> 9) & 0x7f;
    let split_count = ((tag >> 6) & 0x07) as u8;
    let mut flags = if split_count == 0 { 0 } else { FLAG_SPLIT };
    if encoded_flags & 1 != 0 {
        flags |= FLAG_PAD64;
    }
    if encoded_flags & (1 << 1) != 0 {
        flags |= FLAG_FAKE;
    }
    if encoded_flags & (1 << 2) != 0 {
        flags |= FLAG_SEQOVL;
    }
    if encoded_flags & (1 << 3) != 0 {
        flags |= FLAG_ORDER;
    }
    if encoded_flags & (1 << 4) != 0 {
        flags |= FLAG_QUIC_SPLIT;
    }
    if encoded_flags & (1 << 5) != 0 {
        flags |= FLAG_RAW;
    }
    if encoded_flags & (1 << 6) != 0 {
        flags |= FLAG_COMPOSITE;
    }
    Some(DecodedModel {
        schema: SCHEMA,
        family,
        flags,
        split_count,
        partial: true,
    })
}

fn parse_fake<'a>(parts: impl Iterator<Item = &'a str>) -> FakeModel {
    let mut fake = FakeModel::default();
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key {
            "payload" => fake.payload = value.parse().unwrap_or(0),
            "poison" => fake.poison = value.parse().unwrap_or(0),
            "repeats" => fake.repeats = value.parse().unwrap_or(0),
            "gap_us" => fake.gap_us = value.parse().unwrap_or(0),
            "place" => fake.place = value.to_owned(),
            "tlsmod" => fake.tls_mod = value.to_owned(),
            _ => {}
        }
    }
    fake
}

fn parse_seqovl<'a>(parts: impl Iterator<Item = &'a str>) -> SeqOvlModel {
    let mut seqovl = SeqOvlModel::default();
    for part in parts {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key {
            "payload" => seqovl.payload = value.parse().unwrap_or(0),
            "poison" => seqovl.poison = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    seqovl
}

fn parse_u8(value: Option<&str>) -> u8 {
    value
        .and_then(|value| value.parse::<u8>().ok())
        .unwrap_or(0)
}

fn parse_u16(value: Option<&str>) -> u16 {
    value
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0)
}

fn parse_u32(value: Option<&str>) -> u32 {
    value
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_family_has_a_compact_model() {
        let cases = [
            (
                "r2o-plan 1 5\nproto tcp tls\nsplit payload_start +10\norder forward\n",
                PlanFamily::MeasuredSplit,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nsplit sni_middle +0\norder forward\n",
                PlanFamily::MeasuredSplit,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nscope 198.51.100.1:443 example.com\nsplit payload_start +10\norder 1,3,2\n",
                PlanFamily::TcpOrder,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\npayload-pad64 2 172 15\norder forward\n",
                PlanFamily::Pad64,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nfake payload=1 poison=1 repeats=1 gap_us=0 place=before\n",
                PlanFamily::Fake,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\npoison 1 badsum\n",
                PlanFamily::Fake,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nseqovl payload=1 poison=0\n",
                PlanFamily::Seqovl,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\npayload-pad64 2 172 15\nseqovl payload=2 poison=0\norder forward\n",
                PlanFamily::Composite,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nfake payload=1 poison=1\nseqovl payload=2 poison=0\n",
                PlanFamily::Composite,
                6,
            ),
            (
                "r2o-plan 1 1\nproto tcp unknown\nsplit payload_start +10\norder forward\n",
                PlanFamily::Raw,
                6,
            ),
            (
                "r2o-plan 1 1\nproto udp quic\nquicsplit 1\npayload 1 abcdef\n",
                PlanFamily::Quic,
                17,
            ),
            (
                "r2o-plan 1 10\nproto tcp tls\nquicsplit 1\n",
                PlanFamily::Quic,
                17,
            ),
            (
                "r2o-plan 1 11\nproto tcp http\nsplit sni_middle +0\n",
                PlanFamily::Http,
                6,
            ),
            (
                "r2o-plan 1 11\nproto udp dns\npayload 1 abcdef\n",
                PlanFamily::Dns,
                17,
            ),
            (
                "r2o-plan 1 7\nproto udp voice\nipfrag 1\n",
                PlanFamily::Voice,
                17,
            ),
        ];
        for (text, family, transport) in cases {
            let model = PlanModel::from_text(text);
            assert_eq!(model.family, family, "{text}");
            assert_eq!(model.transport, transport, "{text}");
            assert_eq!(model.schema, SCHEMA);
            assert_eq!(decode_tag(model.tag()).unwrap().family, family);
            assert_eq!(PlanModel::tag_from_text(text), model.tag());
            assert_eq!(
                serde_json::to_value(family).unwrap(),
                serde_json::Value::String(family.name().into())
            );
        }
    }

    #[test]
    fn tag_roundtrip_keeps_family_split_and_composition() {
        let text = "r2o-plan 1 5\nproto tcp tls\nsplit payload_start +10\nsplit payload_start +20\norder 1,3,2\n";
        let model = PlanModel::from_text(text);
        let decoded = decode_tag(model.tag()).unwrap();
        assert_eq!(decoded.family, PlanFamily::TcpOrder);
        assert_eq!(decoded.split_count, 2);
        assert!(decoded.flags & FLAG_COMPOSITE != 0);
        assert!(decoded.partial);
        assert_eq!(decode_tag(0), None);
        assert_eq!(decode_tag(TAG_VERSION << 4), None);
    }

    #[test]
    fn composite_is_detected_across_directive_kinds_and_repeats() {
        let mixed = PlanModel::from_text(
            "r2o-plan 1 5\nproto tcp tls\npayload-pad64 1 3128 15\nfake payload=1 poison=1 repeats=7 gap_us=0 place=before\n",
        );
        assert!(mixed.flags & FLAG_COMPOSITE != 0);
        let repeated = PlanModel::from_text(
            "r2o-plan 1 5\nproto tcp tls\nsplit payload_start +10\nsplit payload_start +20\n",
        );
        assert!(repeated.flags & FLAG_COMPOSITE != 0);
    }

    #[test]
    fn composite_keeps_repeated_parameters_and_linked_references() {
        let text = concat!(
            "r2o-plan 1 15\nid 0123456789abcdef0123456789abcdef\nproto tcp tls\n",
            "payload-pad64 1 64 15\npayload-pad64 2 32 7\npayload-slice 3 1 2 8\n",
            "poison 1 badsum\npoison 2 ttl=3\n",
            "fake payload=1 poison=1 repeats=1 gap_us=50 place=before\n",
            "fake payload=2 poison=2 repeats=2 gap_us=1000 place=after\n",
            "seqovl payload=3 poison=1\n",
            "split hello_middle -4\nsplit sni_end +5\norder reverse\n",
            "pace 70000\ndelay 80000\nsettle 90000\n",
        );
        let model = PlanModel::from_text(text);
        assert_eq!(model.family, PlanFamily::Composite);
        assert_eq!(model.tag(), PlanModel::tag_from_text(text));
        let saved = serde_json::to_value(&model).unwrap();
        assert_eq!(saved["pad64"]["block"], 1);
        assert_eq!(saved["fake"]["payload"], 1);
        assert_eq!(saved["seqovl"]["payload"], 3);
        assert_eq!(saved["seqovl"]["poison"], 1);
        assert_eq!(saved["pace_us"], 70000);
        assert_eq!(saved["delay_us"], 80000);
        assert_eq!(saved["settle_us"], 90000);
        assert_eq!(
            saved["components"],
            serde_json::json!([
                {"kind":"pad64","block":2,"length":32,"fill":7,"prefix":false},
                {"kind":"payload_slice","id":3,"source":1,"offset":2,"length":8},
                {"kind":"poison","id":1,"options":["badsum"]},
                {"kind":"poison","id":2,"options":["ttl=3"]},
                {"kind":"fake","payload":2,"poison":2,"repeats":2,"gap_us":1000,"place":"after","tls_mod":""},
                {"kind":"split","anchor":"hello_middle","offset":-4},
                {"kind":"split","anchor":"sni_end","offset":5},
            ])
        );
        let compiled = crate::plan_text::compile_plan(text).unwrap();
        let plan = compiled.plan();
        assert_eq!(plan.splits.len(), 2);
        assert_eq!(plan.fakes.len(), 2);
        assert_eq!(plan.seq_overlays.len(), 1);
    }

    #[test]
    fn quic_and_scoped_models_keep_parameters_without_changing_the_tag() {
        let quic = "proto udp quic\nquicsplit 1\nipfrag 2\nudplen 1400\n";
        let model = PlanModel::from_text(quic);
        assert_eq!(model.family, PlanFamily::Quic);
        assert_eq!(model.transport, 17);
        assert_eq!(model.fragment_mode, Some(2));
        assert_eq!(model.udp_length, Some(1400));
        assert_eq!(model.tag(), PlanModel::tag_from_text(quic));
        let scoped = PlanModel::from_text("proto tcp tls\nscope [2001:db8::1]:443 example.org\n");
        let scope = scoped.scope.unwrap();
        assert_eq!(scope.endpoint, "[2001:db8::1]:443");
        assert_eq!(scope.host, "example.org");
        let legacy = decode_tag(PlanModel::tag_from_text(
            "proto tcp tls\nsplit sni_end +2\n",
        ))
        .unwrap();
        assert_ne!(legacy.flags & FLAG_SPLIT, 0);
    }
}
