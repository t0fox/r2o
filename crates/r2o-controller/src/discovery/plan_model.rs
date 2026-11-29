//! Compact, versioned view of an existing executable plan.
//!
//! The plan text remains the source of truth. This module extracts only the
//! metadata needed to identify the family and composite directives; it never
//! copies payload bytes, creates another executable plan or changes catalog
//! serialization. The same model is derived on demand for a saved `Plan`, while
//! a 16-bit tag can outlive the plan in the bounded outcomes history.

use super::outcomes::PlanFamily;
use serde::Serialize;

pub const SCHEMA: u8 = 1;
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
pub struct PlanModel {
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
    pub pace_us: u16,
    pub settle_us: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pad64: Option<Pad64Model>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake: Option<FakeModel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seqovl: Option<SeqOvlModel>,
}

impl PlanModel {
    /// Full view used by `/api/status` and tests. It never leaves the process
    /// as part of the catalog and is derived from the existing plan text.
    pub fn from_text(text: &str) -> Self {
        Self::parse(text, true)
    }

    /// Allocation-free tag for the terminal discovery event path. Only the
    /// family and composition fields that fit the versioned history tag are
    /// collected here.
    pub fn tag_from_text(text: &str) -> u16 {
        Self::parse(text, false).tag()
    }

    /// Compact history tag. The full model remains available while the plan
    /// exists; this tag keeps the family and composition after a plan is gone.
    pub fn tag(&self) -> u16 {
        let family = family_code(self.family);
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

    fn parse(text: &str, detailed: bool) -> Self {
        let mut model = Self {
            schema: SCHEMA,
            family: PlanFamily::classify(text),
            transport: 6,
            ..Self::default()
        };
        for raw in text.lines() {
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
                "pace" | "delay" => model.pace_us = parse_u16(parts.next()),
                "settle" => model.settle_us = parse_u16(parts.next()),
                "split" => {
                    model.split_count = model.split_count.saturating_add(1);
                    model.flags |= FLAG_SPLIT;
                }
                "order" => {
                    model.flags |= FLAG_ORDER;
                    if detailed {
                        let order = parts.collect::<Vec<_>>().join(" ");
                        if !order.is_empty() {
                            let mut order = order;
                            order.truncate(32);
                            model.order = Some(order);
                        }
                    }
                }
                "payload-pad64" | "payload-pad" => {
                    model.pad64_count = model.pad64_count.saturating_add(1);
                    model.flags |= FLAG_PAD64;
                    if detailed && model.pad64.is_none() {
                        model.pad64 = Some(Pad64Model {
                            block: parse_u16(parts.next()),
                            length: parse_u16(parts.next()),
                            fill: parse_u8(parts.next()),
                            prefix: parts.next().is_some(),
                        });
                    }
                }
                "fake" => {
                    model.fake_count = model.fake_count.saturating_add(1);
                    model.flags |= FLAG_FAKE;
                    if detailed && model.fake.is_none() {
                        model.fake = Some(parse_fake(parts));
                    }
                }
                "poison" => {
                    model.poison_count = model.poison_count.saturating_add(1);
                    model.flags |= FLAG_POISON;
                }
                "seqovl" => {
                    model.seqovl_count = model.seqovl_count.saturating_add(1);
                    model.flags |= FLAG_SEQOVL;
                    if detailed && model.seqovl.is_none() {
                        model.seqovl = Some(parse_seqovl(parts));
                    }
                }
                "payload-slice" => model.flags |= FLAG_PAYLOAD_SLICE,
                "scope" => model.flags |= FLAG_SCOPED,
                "guard" => model.flags |= FLAG_GUARD,
                "oob" => model.flags |= FLAG_OOB,
                "ipfrag" => model.flags |= FLAG_IPFRAG,
                "udplen" => model.flags |= FLAG_UDPLEN,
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

/// Partial history metadata decoded from a tag. It is never used to rank or
/// apply a plan; it only prevents family/composition from becoming unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct DecodedModel {
    pub schema: u8,
    pub family: PlanFamily,
    pub flags: u16,
    pub split_count: u8,
    pub partial: bool,
}

pub fn decode_tag(tag: u16) -> Option<DecodedModel> {
    if tag == 0 {
        return None;
    }
    let version = (tag >> 4) & 0x03;
    if version != TAG_VERSION {
        return None;
    }
    let family = family_from_code(tag & 0x0f)?;
    let encoded_flags = (tag >> 9) & 0x7f;
    let mut flags = 0;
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
        split_count: ((tag >> 6) & 0x07) as u8,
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

fn family_code(family: PlanFamily) -> u16 {
    match family {
        PlanFamily::Other => 1,
        PlanFamily::MeasuredSplit => 2,
        PlanFamily::TcpOrder => 3,
        PlanFamily::FallbackPad64 => 4,
        PlanFamily::FallbackFake => 5,
        PlanFamily::FallbackSeqovl => 6,
        PlanFamily::FallbackMixed => 7,
        PlanFamily::Raw => 8,
        PlanFamily::Quic => 9,
        PlanFamily::Http => 10,
        PlanFamily::Dns => 11,
        PlanFamily::Voice => 12,
    }
}

fn family_from_code(code: u16) -> Option<PlanFamily> {
    Some(match code {
        1 => PlanFamily::Other,
        2 => PlanFamily::MeasuredSplit,
        3 => PlanFamily::TcpOrder,
        4 => PlanFamily::FallbackPad64,
        5 => PlanFamily::FallbackFake,
        6 => PlanFamily::FallbackSeqovl,
        7 => PlanFamily::FallbackMixed,
        8 => PlanFamily::Raw,
        9 => PlanFamily::Quic,
        10 => PlanFamily::Http,
        11 => PlanFamily::Dns,
        12 => PlanFamily::Voice,
        _ => return None,
    })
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
                PlanFamily::FallbackPad64,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nfake payload=1 poison=1 repeats=1 gap_us=0 place=before\n",
                PlanFamily::FallbackFake,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\npoison 1 badsum\n",
                PlanFamily::FallbackFake,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nseqovl payload=1 poison=0\n",
                PlanFamily::FallbackSeqovl,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\npayload-pad64 2 172 15\nseqovl payload=2 poison=0\norder forward\n",
                PlanFamily::FallbackMixed,
                6,
            ),
            (
                "r2o-plan 1 5\nproto tcp tls\nfake payload=1 poison=1\nseqovl payload=2 poison=0\n",
                PlanFamily::FallbackMixed,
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
}
