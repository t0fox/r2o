use crate::catalog::{Binding, Catalog};
use crate::discovery::DiscoveryTarget;
pub use crate::discovery::plan_model::Order;
pub(crate) use crate::discovery::plan_model::compatible_profile;
use crate::discovery::plan_model::{Anchor, PlanParameters};
use r2o_core::control::{self, SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN};
use r2o_core::plan::{Plan, TCP_ORDER_EXEC, TCP_ORDER_MAX_PARTS, WIRE_BATCH_MAX};
use serde::de::{Error, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Write;
use std::net::SocketAddr;

const MULTICUT_VERSION: u8 = 1;
const MULTICUT_VETO: u8 = 0x80;
const MULTICUT_BYTES: usize = 28;
const MULTICUT_HEX_LEN: usize = MULTICUT_BYTES * 2;
const MULTICUT_MAX_CUTS: usize = TCP_ORDER_MAX_PARTS - 1;
const MULTICUT_MAX_PACE: u16 = 60_000;

/// Переносимый дескриптор измеренного порядка с несколькими разрезами.
///
/// Абсолютные позиции не сохраняются: каждый разрез задан привязкой к
/// полезной нагрузке или SNI и знаковым смещением. Поэтому дескриптор можно
/// пересчитать на ClientHello с другой длиной имени.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MultiCutOrder {
    cuts: u8,
    anchors: [u8; MULTICUT_MAX_CUTS],
    offsets: [i16; MULTICUT_MAX_CUTS],
    // Одна перестановка частей 1..=cuts+1; неиспользованный хвост нулевой.
    order: [u8; TCP_ORDER_MAX_PARTS],
    pace: u16,
    veto: bool,
}

impl MultiCutOrder {
    pub const EMPTY: Self = Self {
        cuts: 0,
        anchors: [0; MULTICUT_MAX_CUTS],
        offsets: [0; MULTICUT_MAX_CUTS],
        order: [0; TCP_ORDER_MAX_PARTS],
        pace: 0,
        veto: false,
    };

    /// Создаёт проверенный дескриптор. `order` — перестановка `1..=cuts+1`.
    pub fn new(pace: u16, cuts: &[(u8, i16)], order: &[u8]) -> Option<Self> {
        if cuts.is_empty()
            || cuts.len() > MULTICUT_MAX_CUTS
            || pace > MULTICUT_MAX_PACE
            || order.len() != cuts.len() + 1
        {
            return None;
        }
        let mut anchors = [0; MULTICUT_MAX_CUTS];
        let mut offsets = [0; MULTICUT_MAX_CUTS];
        for (index, &(anchor, offset)) in cuts.iter().enumerate() {
            if !matches!(anchor, 0 | 1 | 2 | 5)
                || cuts[..index].iter().any(|&(other_anchor, other_offset)| {
                    other_anchor == anchor && other_offset == offset
                })
            {
                return None;
            }
            anchors[index] = anchor;
            offsets[index] = offset;
        }
        let mut permutation = [0; TCP_ORDER_MAX_PARTS];
        for (index, &part) in order.iter().enumerate() {
            if part == 0 || usize::from(part) > order.len() || order[..index].contains(&part) {
                return None;
            }
            permutation[index] = part;
        }
        Some(Self {
            cuts: cuts.len() as u8,
            anchors,
            offsets,
            order: permutation,
            pace,
            veto: false,
        })
    }

    pub fn cut_count(self) -> usize {
        usize::from(self.cuts)
    }

    pub fn is_empty(self) -> bool {
        self.cuts == 0
    }

    pub fn pace_us(self) -> u16 {
        self.pace
    }

    pub fn vetoed(self) -> bool {
        self.veto
    }

    pub fn with_veto(mut self, veto: bool) -> Self {
        self.veto = veto;
        self
    }

    pub fn cuts(self) -> impl Iterator<Item = (u8, i16)> {
        (0..self.cut_count()).map(move |index| (self.anchors[index], self.offsets[index]))
    }

    /// Устойчивый ключ для дедупликации и ранжирования подсказок. Запрет
    /// не входит в ключ: он блокирует тот же дескриптор из другой строки.
    pub fn key(&self) -> u64 {
        let encoded = self.with_veto(false).encode();
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in encoded.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    pub fn encode(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut writer = BitWriter::default();
        writer.push(
            u32::from(MULTICUT_VERSION | if self.veto { MULTICUT_VETO } else { 0 }),
            8,
        );
        writer.push(u32::from(self.cuts), 4);
        writer.push(0, 4);
        for index in 0..MULTICUT_MAX_CUTS {
            writer.push(u32::from(self.anchors[index]), 3);
            writer.push(u32::from(self.offsets[index] as u16), 16);
        }
        for part in self.order {
            writer.push(u32::from(part), 4);
        }
        writer.push(u32::from(self.pace), 16);
        let mut text = String::with_capacity(MULTICUT_HEX_LEN);
        for byte in writer.bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    pub fn decode(text: &str) -> Option<Self> {
        if text.len() != MULTICUT_HEX_LEN
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let mut bytes = [0; MULTICUT_BYTES];
        for (slot, chunk) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
            *slot = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
        }
        let mut reader = BitReader::new(&bytes);
        let version = reader.read(8)? as u8;
        let veto = version & MULTICUT_VETO != 0;
        if version & !MULTICUT_VETO != MULTICUT_VERSION {
            return None;
        }
        let cuts = reader.read(4)? as u8;
        if reader.read(4)? != 0 || cuts == 0 || usize::from(cuts) > MULTICUT_MAX_CUTS {
            return None;
        }
        let mut anchors = [0; MULTICUT_MAX_CUTS];
        let mut offsets = [0; MULTICUT_MAX_CUTS];
        for index in 0..MULTICUT_MAX_CUTS {
            anchors[index] = reader.read(3)? as u8;
            offsets[index] = reader.read(16)? as u16 as i16;
        }
        let mut order = [0; TCP_ORDER_MAX_PARTS];
        for slot in &mut order {
            *slot = reader.read(4)? as u8;
        }
        let pace = reader.read(16)? as u16;
        if reader.read(4)? != 0 {
            return None;
        }
        let mut decoded = Self::new(
            pace,
            &(0..usize::from(cuts))
                .map(|index| (anchors[index], offsets[index]))
                .collect::<Vec<_>>(),
            &order[..usize::from(cuts) + 1],
        )?;
        decoded.veto = veto;
        (decoded.encode() == text).then_some(decoded)
    }

    /// Пересчитывает абсолютные разрезы на текущем ClientHello и собирает
    /// текст плана с тем же исполнителем TCP-order, что и холодные контроли.
    pub fn materialize(
        &self,
        hello: &[u8],
        endpoint: SocketAddr,
        host: &str,
        send_cap: usize,
    ) -> Option<String> {
        if self.is_empty()
            || self.veto
            || hello.len() > 16_384
            || !r2o_core::plan::TcpOrder::valid_scope(endpoint, host)
        {
            return None;
        }
        let sni = r2o_core::tls::complete_sni(hello)?;
        if !hello[sni.clone()].eq_ignore_ascii_case(host.as_bytes()) {
            return None;
        }
        let mut cuts = [0; MULTICUT_MAX_CUTS];
        let count = self.cut_count();
        for index in 0..count {
            let position = anchor_position(self.anchors[index], &sni)?;
            let cut = position.checked_add_signed(isize::from(self.offsets[index]))?;
            if cut == 0 || cut >= hello.len() {
                return None;
            }
            if index != 0 && cut <= cuts[index - 1] {
                return None;
            }
            cuts[index] = cut;
        }
        if !cuts[..count]
            .iter()
            .any(|&cut| sni.start < cut && cut < sni.end)
        {
            return None;
        }
        if count == 1 && !(sni.start < cuts[0] && cuts[0] < sni.end) {
            return None;
        }
        let segment = if send_cap == 0 {
            1400
        } else {
            send_cap.checked_sub(100)?
        };
        if !(1..=usize::from(u16::MAX)).contains(&segment) {
            return None;
        }
        let wire_packets = cuts[..count]
            .iter()
            .copied()
            .chain([hello.len()])
            .scan(0, |start, end| {
                let length = end - *start;
                *start = end;
                Some(length.div_ceil(segment))
            })
            .sum::<usize>();
        if wire_packets > WIRE_BATCH_MAX {
            return None;
        }
        let mut text =
            String::with_capacity(256 + host.len() + endpoint.to_string().len() + count * 32);
        write!(text,
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment {}\nscope {} {}\n",
            hello.len(),
            sni.start,
            sni.len(),
            segment,
            endpoint,
            host
        ).ok()?;
        for cut in &cuts[..count] {
            writeln!(text, "split payload_start +{cut}").ok()?;
        }
        write!(text, "order {}", self.order[0]).ok()?;
        for part in &self.order[1..=count] {
            write!(text, ",{part}").ok()?;
        }
        text.push('\n');
        if self.pace != 0 {
            writeln!(text, "pace {}", self.pace).ok()?;
        }
        Some(text)
    }

    /// Пересчитываемый рецепт: без измеренной длины и offset SNI. Датапат
    /// материализует разрезы от фактического SNI на каждом ClientHello.
    pub fn recipe_text(&self, endpoint: SocketAddr, host: &str, segment: usize) -> Option<String> {
        if self.is_empty()
            || self.veto
            || !r2o_core::plan::TcpOrder::valid_scope(endpoint, host)
            || !(1..=16_384).contains(&segment)
        {
            return None;
        }
        let count = self.cut_count();
        let order = &self.order[..=count];
        let mut text = String::with_capacity(256 + host.len() * 2 + count * 24);
        write!(
            text,
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\nsegment {segment}\nscope {endpoint} {host}\n"
        )
        .ok()?;
        for index in 0..count {
            let anchor = match self.anchors[index] {
                1 => "sni_start",
                2 => "sni_end",
                5 => "sni_middle",
                _ => return None,
            };
            writeln!(text, "split {anchor} {}", self.offsets[index]).ok()?;
        }
        write!(text, "order {}", order[0]).ok()?;
        for part in &order[1..] {
            write!(text, ",{part}").ok()?;
        }
        text.push('\n');
        if self.pace != 0 {
            writeln!(text, "pace {}", self.pace).ok()?;
        }
        Some(text)
    }
}

impl Serialize for MultiCutOrder {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.is_empty() {
            return serializer.serialize_none();
        }
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for MultiCutOrder {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Lenient;
        impl<'de> Visitor<'de> for Lenient {
            type Value = MultiCutOrder;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned multi-cut order or an unknown value")
            }
            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::decode(value).unwrap_or_default())
            }
            fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::decode(&value).unwrap_or_default())
            }
            fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                MultiCutOrder::deserialize(d)
            }
            fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(MultiCutOrder::EMPTY)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(MultiCutOrder::EMPTY)
            }
        }
        deserializer.deserialize_any(Lenient)
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    Some(match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => return None,
    })
}

fn anchor_position(anchor: u8, sni: &std::ops::Range<usize>) -> Option<usize> {
    Some(match anchor {
        0 => 0,
        1 => sni.start,
        2 => sni.end,
        5 => sni.start + sni.len() / 2,
        _ => return None,
    })
}

/// Переводит позицию разреза в ближайшую представимую привязку. Для
/// `payload_start` (код 0) выбор такой же, как у прежнего одноразрезного
/// рецепта: при равном расстоянии побеждает середина имени.
fn recipe_anchor(original: u16, sni: &std::ops::Range<usize>, cut: usize) -> Option<u8> {
    match original {
        0 => [2_u8, 1, 5]
            .into_iter()
            .min_by_key(|&anchor| anchor_position(anchor, sni).unwrap().abs_diff(cut)),
        1 | 2 | 5 => Some(original as u8),
        _ => None,
    }
}

#[derive(Default)]
struct BitWriter {
    bytes: [u8; MULTICUT_BYTES],
    bit: usize,
}

impl BitWriter {
    fn push(&mut self, value: u32, bits: usize) {
        debug_assert!(self.bit + bits <= MULTICUT_BYTES * 8);
        for shift in (0..bits).rev() {
            let index = self.bit / 8;
            let offset = 7 - self.bit % 8;
            self.bytes[index] |= (((value >> shift) & 1) as u8) << offset;
            self.bit += 1;
        }
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    fn read(&mut self, bits: usize) -> Option<u32> {
        if self.bit + bits > self.bytes.len() * 8 {
            return None;
        }
        let mut value = 0;
        for _ in 0..bits {
            let index = self.bit / 8;
            let offset = 7 - self.bit % 8;
            value = (value << 1) | u32::from((self.bytes[index] >> offset) & 1);
            self.bit += 1;
        }
        Some(value)
    }
}

pub fn valid_shape(shape: u8) -> bool {
    shape == SHAPE_ECH_TCP
        || (control::is_tcp_context_shape(shape)
            && matches!(
                control::r2o_link_shape_tcp_base(shape),
                SHAPE_LEGACY | SHAPE_MODERN | SHAPE_ECH_TCP
            ))
}

pub(crate) fn measured_sni(
    target: &DiscoveryTarget,
    hello: &[u8],
) -> Option<(std::ops::Range<usize>, SocketAddr)> {
    if hello.len() > 16_384 {
        return None;
    }
    let tls = r2o_core::tls::parse(hello);
    let sni = r2o_core::tls::complete_sni(hello)?;
    let endpoint = target.endpoint.parse::<SocketAddr>().ok()?;
    let base = control::r2o_link_shape_tcp_base(target.shape);
    let compatible_tls = match base {
        SHAPE_LEGACY => !tls.is_tls13,
        SHAPE_MODERN | SHAPE_ECH_TCP => tls.is_tls13,
        _ => false,
    };
    if !compatible_tls
        || !hello[sni.clone()].eq_ignore_ascii_case(target.host.as_bytes())
        || endpoint.is_ipv4() != (target.family == 4)
    {
        return None;
    }
    Some((sni, endpoint))
}

struct Layout<'a> {
    target: &'a DiscoveryTarget,
    hello: &'a [u8],
    sni: std::ops::Range<usize>,
    segment: usize,
    pace: u32,
}

pub struct Experiment<'a> {
    layout: Layout<'a>,
    cuts: [usize; TCP_ORDER_MAX_PARTS - 1],
    // Привязки сохраняются рядом с абсолютными позициями, чтобы после
    // сортировки каждый разрез пересчитывался относительно своей опоры.
    split_anchors: [u16; TCP_ORDER_MAX_PARTS - 1],
    cut_count: usize,
}

impl<'a> Experiment<'a> {
    pub fn from_measured(
        target: &'a DiscoveryTarget,
        hello: &'a [u8],
        measured: &str,
        send_cap: usize,
    ) -> Option<Self> {
        let (sni, _) = measured_sni(target, hello)?;
        let base = Plan::parse(&crate::plan_text::compile_text(measured).ok()?).ok()?;
        if base.transport != 6
            || base.proto != 1
            || base.splits.is_empty()
            || base.tcp_order.is_some()
            || !base.fakes.is_empty()
            || !base.seq_overlays.is_empty()
            || base.oob_enabled
            || base.settle_us != 0
            || base.delay_us != 0
            || base.input_tcp_flags.is_some()
        {
            return None;
        }
        let mut storage = [0; TCP_ORDER_MAX_PARTS - 1];
        let mut anchors = [0; TCP_ORDER_MAX_PARTS - 1];
        let cut_count = base.splits.len();
        let cuts = storage.get_mut(..cut_count)?;
        let split_anchors = anchors.get_mut(..cut_count)?;
        for ((slot, anchor_slot), split) in cuts
            .iter_mut()
            .zip(split_anchors.iter_mut())
            .zip(&base.splits)
        {
            let anchor = anchor_position(u8::try_from(split.anchor).ok()?, &sni)?;
            let cut = anchor.checked_add_signed(isize::from(split.offset))?;
            if cut == 0 || cut >= hello.len() {
                return None;
            }
            *slot = cut;
            *anchor_slot = split.anchor;
        }
        // Сортировка должна переносить и привязку, иначе после перестановки
        // смещение будет считаться от чужого якоря.
        for index in 1..cut_count {
            let mut current = index;
            while current != 0 && cuts[current - 1] > cuts[current] {
                cuts.swap(current - 1, current);
                split_anchors.swap(current - 1, current);
                current -= 1;
            }
        }
        if cuts.windows(2).any(|pair| pair[0] == pair[1]) || cuts.len() >= TCP_ORDER_MAX_PARTS {
            return None;
        }
        if cuts.len() == 1 && !(sni.start < cuts[0] && cuts[0] < sni.end && sni.end < hello.len()) {
            return None;
        }
        let advertised = if send_cap == 0 {
            1400
        } else {
            send_cap.checked_sub(100)?
        };
        let segment = if base.segment_size == 0 {
            advertised
        } else {
            advertised.min(base.segment_size as usize)
        };
        (segment > 0).then_some(Self {
            layout: Layout {
                target,
                hello,
                sni,
                segment,
                pace: base.pace_us,
            },
            cuts: storage,
            split_anchors: anchors,
            cut_count,
        })
    }

    /// Возвращает параметры плана. Исход и область проверки передаются отдельно.
    pub fn recipe(&self, order: Order) -> Option<PlanParameters> {
        use Anchor::{End, Middle, Start};
        if self.cut_count != 1 {
            return None;
        }
        let cut = self.cuts[0];
        let anchor = match recipe_anchor(self.split_anchors[0], &self.layout.sni, cut)? {
            1 => Start,
            2 => Middle,
            5 => End,
            _ => return None,
        };
        let offset =
            i16::try_from(cut as isize - anchor.position(&self.layout.sni) as isize).ok()?;
        PlanParameters::new(self.layout.pace, offset, anchor, order)
    }

    /// Переносимый дескриптор любого измеренного порядка: от одного до
    /// восьми разрезов. Для `Mixed` с одним разрезом добавляется граница SNI,
    /// как и в `mixed()`.
    pub fn recipe_v2(&self, order: Order) -> Option<MultiCutOrder> {
        if self.cut_count == 0 || self.cut_count > MULTICUT_MAX_CUTS {
            return None;
        }
        let mut cuts = [(0_u8, 0_i16); MULTICUT_MAX_CUTS];
        let mut count = self.cut_count;
        for index in 0..count {
            let cut = self.cuts[index];
            let anchor = recipe_anchor(self.split_anchors[index], &self.layout.sni, cut)?;
            let position = anchor_position(anchor, &self.layout.sni)?;
            cuts[index] = (
                anchor,
                i16::try_from(cut as isize - position as isize).ok()?,
            );
        }
        if order == Order::Mixed && count == 1 {
            if self.layout.sni.end >= self.layout.hello.len() {
                return None;
            }
            cuts[1] = (2, 0);
            count = 2;
        }
        let parts = count + 1;
        let mut segments = [0; TCP_ORDER_MAX_PARTS];
        for (index, part) in segments[..parts].iter_mut().enumerate() {
            *part = index as u8 + 1;
        }
        if order == Order::Reverse {
            segments[..parts].reverse();
        } else if order == Order::Mixed {
            segments.swap(parts - 2, parts - 1);
        }
        let pace = u16::try_from(self.layout.pace).ok()?;
        MultiCutOrder::new(pace, &cuts[..count], &segments[..parts])
    }

    pub fn control(&self, reverse: bool) -> Option<String> {
        if matches!(
            control::r2o_link_shape_tcp_base(self.layout.target.shape),
            SHAPE_ECH_TCP
        ) {
            let endpoint = self.layout.target.endpoint.parse().ok()?;
            let order = if reverse {
                Order::Reverse
            } else {
                Order::Forward
            };
            return self.recipe_v2(order)?.recipe_text(
                endpoint,
                &self.layout.target.host,
                self.layout.segment,
            );
        }
        let cuts = &self.cuts[..self.cut_count];
        let mut parts = [0; TCP_ORDER_MAX_PARTS];
        let order = numbered_order(&mut parts, cuts.len());
        if reverse {
            order.reverse();
        }
        self.layout.text(cuts, order)
    }

    pub fn mixed(&self) -> Option<String> {
        if matches!(
            control::r2o_link_shape_tcp_base(self.layout.target.shape),
            SHAPE_ECH_TCP
        ) {
            let endpoint = self.layout.target.endpoint.parse().ok()?;
            return self.recipe_v2(Order::Mixed)?.recipe_text(
                endpoint,
                &self.layout.target.host,
                self.layout.segment,
            );
        }
        let pair = [self.cuts[0], self.layout.sni.end];
        let cuts = if self.cut_count == 1 {
            &pair[..]
        } else {
            &self.cuts[..self.cut_count]
        };
        let mut parts = [0; TCP_ORDER_MAX_PARTS];
        let order = numbered_order(&mut parts, cuts.len());
        order.swap(cuts.len() - 1, cuts.len());
        self.layout.text(cuts, order)
    }
}

impl PlanParameters {
    pub fn materialize(
        self,
        target: &DiscoveryTarget,
        hello: &[u8],
        send_cap: usize,
    ) -> Option<String> {
        Self::materializer(target, hello, send_cap)?(self)
    }

    /// Использует один ClientHello и предел отправки для проверки нескольких вариантов плана.
    pub fn materializer<'a>(
        target: &'a DiscoveryTarget,
        hello: &'a [u8],
        send_cap: usize,
    ) -> Option<impl Fn(Self) -> Option<String> + 'a> {
        if !compatible_profile(target.shape, target.tcp_profile())
            || !matches!(target.family, 4 | 6)
        {
            return None;
        }
        let (sni, endpoint) = measured_sni(target, hello)?;
        if !r2o_core::plan::TcpOrder::valid_scope(endpoint, &target.host) {
            return None;
        }
        let segment = if send_cap == 0 {
            1400
        } else {
            send_cap.checked_sub(100)?
        };
        if !(1..=usize::from(u16::MAX)).contains(&segment) {
            return None;
        }
        Some(move |recipe: Self| {
            let recipe = recipe.measured()?;
            let cut = recipe
                .anchor
                .position(&sni)
                .checked_add_signed(isize::from(recipe.offset))?;
            if cut <= sni.start || cut >= sni.end {
                return None;
            }
            let cuts = [cut, sni.end];
            let layout = Layout {
                target,
                hello,
                sni: sni.clone(),
                segment,
                pace: u32::from(recipe.pace),
            };
            match recipe.order {
                Order::Forward => layout.text(&cuts[..1], &[1, 2]),
                Order::Reverse => layout.text(&cuts[..1], &[2, 1]),
                Order::Mixed if cuts[1] < hello.len() => layout.text(&cuts, &[1, 3, 2]),
                Order::Mixed => None,
            }
        })
    }
}

fn numbered_order(storage: &mut [usize; TCP_ORDER_MAX_PARTS], cuts: usize) -> &mut [usize] {
    let order = &mut storage[..=cuts];
    for (i, part) in order.iter_mut().enumerate() {
        *part = i + 1;
    }
    order
}

impl Layout<'_> {
    fn text(&self, cuts: &[usize], order: &[usize]) -> Option<String> {
        // Проверить весь физический пакет до того, как верификатор займёт сокет.
        let count = cuts
            .iter()
            .copied()
            .chain([self.hello.len()])
            .scan(0, |start, end| {
                let length = end - *start;
                *start = end;
                Some(length.div_ceil(self.segment))
            })
            .sum::<usize>();
        if count > r2o_core::plan::WIRE_BATCH_MAX {
            return None;
        }
        let mut text = String::with_capacity(
            256 + self.target.host.len() + self.target.endpoint.len() + cuts.len() * 32,
        );
        write!(text,
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment {}\nscope {} {}\n",
            self.hello.len(),
            self.sni.start,
            self.sni.len(),
            self.segment,
            self.target.endpoint,
            self.target.host
        ).ok()?;
        for cut in cuts {
            writeln!(text, "split payload_start +{cut}").ok()?;
        }
        write!(text, "order {}", order[0]).ok()?;
        for part in &order[1..] {
            write!(text, ",{part}").ok()?;
        }
        text.push('\n');
        if self.pace != 0 {
            writeln!(text, "pace {}", self.pace).ok()?;
        }
        Some(text)
    }
}

pub fn catalog_key(binding: &Binding, plan: &Plan) -> Option<String> {
    let (endpoint, host) = plan.scoped_tls_target()?;
    if binding.kind != "tcpord"
        || binding.target != host
        || binding.port != endpoint.port()
        || binding.family != if endpoint.is_ipv4() { 4 } else { 6 }
        || binding.transport != 6
        || !valid_shape(binding.shape)
        || binding.tcp_profile != control::r2o_link_shape_tcp_profile(binding.shape)
        || binding.verified_by != 1
    {
        return None;
    }
    control::tcp_order_plan_key(endpoint, host.as_bytes())
}

pub(crate) fn save(
    catalog: &mut Catalog,
    target: &DiscoveryTarget,
    canonical_text: &str,
    now: i64,
    input: u8,
    verified_by: u8,
) -> Result<String, String> {
    use crate::discovery::{bind_confirmed, stable_plan_id, text_with_id};
    let plan = crate::plan_text::compile_plan(canonical_text)?;
    let plan = plan.plan();
    let shape = if plan.tls_record_split.is_some() {
        control::r2o_link_shape_tcp_context(target.shape, target.tcp_profile())
    } else {
        target.shape
    };
    let id = stable_plan_id(target.family, shape, canonical_text);
    let text = text_with_id(canonical_text, &id)?;
    let endpoint = target
        .endpoint
        .parse::<SocketAddr>()
        .map_err(|error| error.to_string())?;
    let binding = Binding {
        kind: "tcpord".into(),
        target: target.host.clone(),
        port: endpoint.port(),
        family: target.family,
        shape,
        transport: 6,
        tcp_profile: target.tcp_profile(),
        verified_by: 1,
        ..Binding::default()
    };
    let key = catalog_key(&binding, plan)
        .filter(|_| {
            plan.scoped_tls_target()
                .is_some_and(|(plan_endpoint, _)| plan_endpoint == endpoint)
        })
        .ok_or("invalid measured TCP scope")?;
    let box_id = format!("order-{}", stable_plan_id(target.family, shape, &key));
    if let Some(record) = catalog.boxes.iter_mut().find(|record| record.id == box_id) {
        if record
            .bindings
            .iter()
            .any(|binding| binding.kind != "tcpord")
        {
            return Err("measured TCP scope collides with an existing box".into());
        }
    } else {
        let scoped = catalog.boxes.iter().enumerate().filter(|(_, record)| {
            !record.bindings.is_empty() && record.bindings.iter().all(|b| b.kind == "tcpord")
        });
        if scoped.clone().count() >= 64
            && let Some((index, _)) = scoped.min_by_key(|(_, record)| record.updated)
        {
            catalog.boxes.remove(index);
        }
    }
    bind_confirmed(
        catalog,
        &box_id,
        &id,
        &text,
        "tls",
        &target.host,
        "tcpord",
        6,
        target.family,
        shape,
        target.tcp_profile(),
        // Для tcpord рабочая привязка требует пробы. Рукопожатие
        // оставляем слабым даже при наличии ClientHello клиента.
        if matches!(verified_by, 5 | 6) {
            verified_by
        } else {
            1
        },
        input,
        now,
        endpoint.port(),
        &endpoint.to_string(),
        None,
    )?;
    // Удаляем лишь программы без привязок. Первый слабый кандидат не
    // должен оставлять рабочий план или соседнюю WAN без текста рецепта.
    if let Some(record) = catalog.boxes.iter_mut().find(|record| record.id == box_id) {
        record
            .plans
            .retain(|saved| record.bindings.iter().any(|b| b.plan_id == saved.id));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::plan::PacketInput;

    #[test]
    fn multicut_order_round_trip_keeps_one_two_and_eight_cuts() {
        let eight: Vec<_> = (0..8)
            .map(|index| (1_u8, i16::try_from(index + 1).unwrap()))
            .collect();
        for (pace, cuts, order) in [
            (0, vec![(2_u8, 0_i16)], vec![1_u8, 2]),
            (120, vec![(1, 1), (2, -1)], vec![2, 1, 3]),
            (60_000, eight, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ] {
            let recipe = MultiCutOrder::new(pace, &cuts, &order).unwrap();
            let hex = recipe.encode();
            assert_eq!(hex.len(), 56);
            assert!(hex.len() <= 64);
            assert!(
                hex.bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
            assert_eq!(MultiCutOrder::decode(&hex), Some(recipe));
            let uppercase = hex.to_uppercase();
            if uppercase != hex {
                assert_eq!(MultiCutOrder::decode(&uppercase), None);
            }
            assert_eq!(MultiCutOrder::decode(&hex[..hex.len() - 2]), None);
            let vetoed = recipe.with_veto(true);
            assert_eq!(MultiCutOrder::decode(&vetoed.encode()), Some(vetoed));
        }
        assert!(MultiCutOrder::new(0, &[(1, 1)], &[1]).is_none());
        assert!(MultiCutOrder::new(0, &[(1, 1)], &[1, 1, 2]).is_none());
        let reverse = MultiCutOrder::new(0, &[(1, 1)], &[2, 1]).unwrap();
        assert_eq!(MultiCutOrder::decode(&reverse.encode()), Some(reverse));
        assert!(MultiCutOrder::new(0, &[(1, 1)], &[2, 2]).is_none());
        assert!(MultiCutOrder::new(0, &[(1, 1)], &[1, 3]).is_none());
        assert!(MultiCutOrder::new(0, &[(1, 1), (1, 1)], &[1, 2, 3]).is_none());
        assert!(MultiCutOrder::new(0, &vec![(1, 1); 9], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 1]).is_none());
        assert!(MultiCutOrder::decode(&"00".repeat(MULTICUT_BYTES)).is_none());
        let with_letters = MultiCutOrder::new(0x00ab, &[(1, 1)], &[1, 2]).unwrap();
        let hex = with_letters.encode();
        assert!(hex.bytes().any(|byte| (b'a'..=b'f').contains(&byte)));
        assert_eq!(MultiCutOrder::decode(&hex.to_uppercase()), None);
    }

    #[test]
    fn multicut_materialize_recomputes_anchors_for_each_client_hello() {
        let endpoint = "198.51.100.2:443".parse().unwrap();
        for host in ["a.test", "much-longer-server-name.example"] {
            let hello = crate::hello::modern_client_hello(host).unwrap();
            let sni = r2o_core::tls::complete_sni(&hello).unwrap();
            let recipe = MultiCutOrder::new(120, &[(1, 2), (2, -1)], &[2, 1, 3]).unwrap();
            let text = recipe.materialize(&hello, endpoint, host, 1500).unwrap();
            let plan = Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
            assert_eq!(plan.splits.len(), 2);
            assert_eq!(plan.splits[0].offset as usize, sni.start + 2);
            assert_eq!(plan.splits[1].offset as usize, sni.end - 1);
            assert_eq!(plan.segment_size, 1400);
            assert_eq!(plan.pace_us, 120);
            let order = plan.tcp_order.unwrap();
            assert_eq!(order.segments, vec![2, 1, 3]);
            assert_eq!(order.host, host);
            assert_eq!(order.endpoint, endpoint);

            // Один разрез должен попадать внутрь SNI, а `Mixed` с одним
            // измеренным разрезом дополнительно использует конец имени.
            let mixed = MultiCutOrder::new(0, &[(1, 2), (2, 0)], &[1, 3, 2]).unwrap();
            let plan = Plan::parse(
                &crate::plan_text::compile_text(
                    &mixed.materialize(&hello, endpoint, host, 1500).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(plan.splits[0].offset as usize, sni.start + 2);
            assert_eq!(plan.splits[1].offset as usize, sni.end);
            assert_eq!(plan.tcp_order.unwrap().segments, vec![1, 3, 2]);
        }
    }

    #[test]
    fn multicut_recipe_text_compiles_without_measured_input() {
        let endpoint = "198.51.100.2:443".parse().unwrap();
        let recipe = MultiCutOrder::new(15000, &[(1, 0), (2, 0)], &[1, 3, 2]).unwrap();
        let text = recipe.recipe_text(endpoint, "www.iana.org", 1400).unwrap();
        assert!(!text.contains("input 1"));
        assert!(text.contains("split sni_start 0"));
        assert!(text.contains("split sni_end 0"));
        let plan = Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
        assert_eq!(plan.input_len, 0);
        assert_eq!(plan.input_sni_off, 0);
        assert_eq!(plan.input_sni_len, 0);
        assert!(plan.input_tls);
        assert_eq!(
            plan.splits
                .iter()
                .map(|split| split.anchor)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(plan.tcp_order.as_ref().unwrap().segments, vec![1, 3, 2]);
    }

    #[test]
    fn ech_cold_experiment_saves_recipe_without_measured_input() {
        let host = "ech-order.example.com";
        let hello = crate::hello::modern_client_hello(host).unwrap();
        let sni = r2o_core::tls::complete_sni(&hello).unwrap();
        let target = DiscoveryTarget {
            host: host.into(),
            endpoint: "198.51.100.2:443".into(),
            family: 4,
            shape: control::SHAPE_ECH_TS,
            tcp_profile: control::TCP_PROFILE_TS,
        };
        let seed = format!(
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment 1400\nsplit payload_start +{}\nsplit payload_start +{}\n",
            hello.len(),
            sni.start,
            sni.len(),
            sni.start + 1,
            sni.end - 1,
        );
        let experiment = Experiment::from_measured(&target, &hello, &seed, 1500).unwrap();
        let mut texts = Vec::new();
        for order in [Order::Forward, Order::Reverse, Order::Mixed] {
            let text = if order == Order::Mixed {
                experiment.mixed().unwrap()
            } else {
                experiment.control(order == Order::Reverse).unwrap()
            };
            assert!(text.contains("input tls-sni"));
            assert!(!text.lines().any(|line| {
                line.starts_with("input ") && line.split_whitespace().count() == 4
            }));
            let plan = Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
            assert_eq!(plan.input_len, 0);
            assert_eq!(plan.input_sni_off, 0);
            assert_eq!(plan.input_sni_len, 0);
            assert_eq!(plan.tcp_order.unwrap().host, host);
            texts.push(text);
        }

        let mut catalog = Catalog::default();
        let id = save(&mut catalog, &target, &texts[0], 100, 2, 1).unwrap();
        let binding = catalog
            .boxes
            .iter()
            .flat_map(|record| record.bindings.iter())
            .find(|binding| binding.plan_id == id)
            .expect("tcpord binding");
        assert_eq!(binding.kind, "tcpord");
        assert_eq!(binding.target, host);
        assert_eq!(binding.shape, control::SHAPE_ECH_TS);
        assert_eq!(binding.tcp_profile, control::TCP_PROFILE_TS);
        let saved = catalog
            .boxes
            .iter()
            .flat_map(|record| record.plans.iter())
            .find(|plan| plan.id == id)
            .expect("saved recipe");
        assert!(saved.text.contains("split sni_start"));
        assert!(saved.text.contains("split sni_end"));
        save(&mut catalog, &target, &texts[0], 101, 2, 1).unwrap();
        assert!(catalog.boxes[0].bindings[0].is_admitted());
        for at in [102, 103] {
            let weak = crate::discovery::add_measured_binding_with_fingerprint_in_box_without_group_verified(
                &mut catalog, &target, &texts[1], at, 1, None, None, 5,
            ).unwrap();
            let record = &catalog.boxes[0];
            assert!(record.plans.iter().any(|plan| plan.id == id));
            let candidate = record.bindings.iter().find(|b| b.plan_id == weak).unwrap();
            assert_eq!(candidate.successes, 0);
            assert!(!candidate.is_admitted());
        }
        let next = save(&mut catalog, &target, &texts[2], 104, 2, 1).unwrap();
        assert_eq!(catalog.boxes[0].plans.len(), 2);
        save(&mut catalog, &target, &texts[2], 105, 2, 1).unwrap();
        assert_eq!(catalog.boxes[0].plans.len(), 1);
        assert_eq!(catalog.boxes[0].plans[0].id, next);
        assert!(catalog.boxes[0].bindings[0].is_admitted());
    }

    #[test]
    fn multicut_materialize_rejects_out_of_range_and_duplicate_cuts() {
        let host = "order.example";
        let hello = crate::hello::modern_client_hello(host).unwrap();
        let endpoint = "198.51.100.2:443".parse().unwrap();
        let hello_len = i16::try_from(hello.len()).unwrap();
        for recipe in [
            // Нулевая позиция и конец буфера не являются разрезом payload.
            MultiCutOrder::new(0, &[(0, 0)], &[1, 2]).unwrap(),
            MultiCutOrder::new(0, &[(0, hello_len)], &[1, 2]).unwrap(),
            // Вне SNI для одноразрезного рецепта.
            MultiCutOrder::new(0, &[(1, -1)], &[1, 2]).unwrap(),
            MultiCutOrder::new(0, &[(2, 0)], &[1, 2]).unwrap(),
            // Ни один разрез не попадает внутрь имени: первый раньше SNI,
            // второй совпадает с его концом.
            MultiCutOrder::new(0, &[(0, 1), (2, 0)], &[1, 2, 3]).unwrap(),
        ] {
            assert!(recipe.materialize(&hello, endpoint, host, 1500).is_none());
        }
        assert!(MultiCutOrder::new(0, &[(1, 2), (1, 2)], &[1, 2, 3]).is_none());
        let valid = MultiCutOrder::new(0, &[(1, 2), (2, -1)], &[1, 2, 3]).unwrap();
        assert!(
            valid
                .materialize(&hello, endpoint, "other.example", 1500)
                .is_none()
        );
        assert!(valid.materialize(&hello, endpoint, host, 100).is_none());
    }

    #[test]
    fn experiment_recipe_v2_reproduces_all_multi_cut_controls() {
        let host = "order.example";
        let (hello, sni) = (0..16)
            .find_map(|_| {
                let mut connection = crate::r2o_tls::r2o_tls_client_connection(
                    host,
                    false,
                    Some(640),
                    rustls::RootCertStore::empty(),
                )
                .unwrap();
                let mut hello = Vec::new();
                connection.write_tls(&mut hello).unwrap();
                let sni = r2o_core::tls::complete_sni(&hello).unwrap();
                (sni.end < hello.len()).then_some((hello, sni))
            })
            .unwrap();
        let target = DiscoveryTarget {
            host: host.into(),
            endpoint: "198.51.100.2:8443".into(),
            family: 4,
            shape: control::SHAPE_MODERN,
            tcp_profile: control::TCP_PROFILE_TS,
        };
        let seed = format!(
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment 1400\nsplit payload_start +{}\nsplit payload_start +{}\n",
            hello.len(),
            sni.start,
            sni.len(),
            sni.start + 1,
            sni.end - 1,
        );
        let experiment = Experiment::from_measured(&target, &hello, &seed, 1500).unwrap();
        for order in [Order::Forward, Order::Reverse, Order::Mixed] {
            let control = if order == Order::Mixed {
                experiment.mixed().unwrap()
            } else {
                experiment.control(order == Order::Reverse).unwrap()
            };
            let recipe = experiment.recipe_v2(order).unwrap();
            assert_eq!(
                recipe.cut_count(),
                if order == Order::Mixed { 2 } else { 2 }
            );
            assert_eq!(
                recipe.materialize(&hello, target.endpoint.parse().unwrap(), &target.host, 1500),
                Some(control)
            );
            let hex = recipe.encode();
            assert!(hex.len() <= 64);
            assert_eq!(MultiCutOrder::decode(&hex), Some(recipe));
        }

        // Восемь разрезов покрывают верхнюю границу дескриптора.
        let splits = (1..=8)
            .map(|offset| format!("split payload_start +{}\n", sni.start + offset))
            .collect::<String>();
        let eight_seed = format!(
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment 1400\n{splits}",
            hello.len(),
            sni.start,
            sni.len(),
        );
        let eight = Experiment::from_measured(&target, &hello, &eight_seed, 1500).unwrap();
        let recipe = eight.recipe_v2(Order::Forward).unwrap();
        assert_eq!(recipe.cut_count(), 8);
        assert_eq!(
            recipe.materialize(&hello, target.endpoint.parse().unwrap(), &target.host, 1500),
            Some(eight.control(false).unwrap())
        );

        // Один разрез: `recipe_v2` должен совпасть с прежним `recipe()` и
        // добавить границу имени только для `Mixed`.
        let single_seed = format!(
            "r2o-plan 1 {TCP_ORDER_EXEC}\nid 00000000000000000000000000000000\nproto tcp tls\nwire tcp-template-v1\ninput tls-sni\ninput {} {} {}\nsegment 1400\nsplit payload_start +{}\n",
            hello.len(),
            sni.start,
            sni.len(),
            sni.start + 1,
        );
        let single = Experiment::from_measured(&target, &hello, &single_seed, 1500).unwrap();
        for order in [Order::Forward, Order::Reverse, Order::Mixed] {
            let control = if order == Order::Mixed {
                single.mixed().unwrap()
            } else {
                single.control(order == Order::Reverse).unwrap()
            };
            let recipe = single.recipe_v2(order).unwrap();
            assert_eq!(
                recipe.materialize(&hello, target.endpoint.parse().unwrap(), &target.host, 1500),
                Some(control)
            );
        }
    }

    #[test]
    fn permutation_keeps_byte_ranges_and_validates_complete_layout_and_limits() {
        let host = "order.example";
        let (hello, sni) = (0..16)
            .find_map(|_| {
                let mut connection = crate::r2o_tls::r2o_tls_client_connection(
                    host,
                    false,
                    Some(640),
                    rustls::RootCertStore::empty(),
                )
                .unwrap();
                let mut hello = Vec::new();
                connection.write_tls(&mut hello).unwrap();
                let sni = r2o_core::tls::complete_sni(&hello).unwrap();
                (sni.end < hello.len()).then_some((hello, sni))
            })
            .unwrap();
        let mut shaped =
            crate::r2o_tls::tcp_order_connection(host, false, hello.len(), sni.start).unwrap();
        let mut actual = Vec::new();
        shaped.write_tls(&mut actual).unwrap();
        assert_eq!(actual.len(), hello.len());
        assert_eq!(r2o_core::tls::complete_sni(&actual), Some(sni.clone()));
        let cut = sni.start + 1;
        let seed = format!(
            "r2o-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsegment 1400\nsplit payload_start +{cut}\norder forward\n"
        );
        let target = DiscoveryTarget {
            host: host.into(),
            endpoint: "198.51.100.2:8443".into(),
            family: 4,
            shape: control::SHAPE_MODERN,
            tcp_profile: control::TCP_PROFILE_TS,
        };
        let experiment = Experiment::from_measured(&target, &hello, &seed, 1500).unwrap();
        let text = experiment.mixed().unwrap();
        let recipe = experiment.recipe(Order::Mixed).unwrap();
        assert_eq!(
            recipe.materialize(&target, &hello, 1500).as_deref(),
            Some(text.as_str())
        );
        let wire = crate::plan_text::compile_text(&text).unwrap();
        assert_eq!(
            u16::from_be_bytes(wire[6..8].try_into().unwrap()),
            TCP_ORDER_EXEC
        );
        for wrong in ["1,1,2", "1,2", "1,3,4", "0,3,2"] {
            assert!(
                crate::plan_text::compile_text(&text.replace("1,3,2", wrong)).is_err(),
                "{wrong}"
            );
        }
        let plan = Plan::parse(&wire).unwrap();
        let seq = u32::MAX - 150;
        let mut input = PacketInput::new(&actual, seq);
        input.tcp_flags = Some(0x18);
        input.segment_cap = 80;
        let result = plan.apply(&input).unwrap();
        assert!(result.emits.iter().all(|emit| emit.bytes.len() <= 80));
        let offsets: Vec<_> = result
            .emits
            .iter()
            .map(|emit| emit.seq.wrapping_sub(seq) as usize)
            .collect();
        assert_eq!(offsets[cut.div_ceil(80)], sni.end);
        assert_eq!(offsets.last(), Some(&cut));
        for (emit, offset) in result.emits.iter().zip(offsets) {
            assert_eq!(&emit.bytes, &actual[offset..offset + emit.bytes.len()]);
        }
        input.segment_cap = 1;
        assert_eq!(plan.apply(&input).unwrap_err().kind(), "too-many-emissions");
        input.segment_cap = 80;
        input.tcp_flags = Some(0x14);
        assert_eq!(plan.apply(&input).unwrap_err().kind(), "mixed-input");
        input.tcp_flags = Some(0x18);
        input.payload = &actual[..actual.len() - 1];
        assert_eq!(plan.apply(&input).unwrap_err().kind(), "mixed-input");
        let mut other = actual.clone();
        other[sni.start] = b'x';
        input.payload = &other;
        assert_eq!(plan.apply(&input).unwrap_err().kind(), "mixed-input");
        let mut moved = actual.clone();
        let following_len = usize::from(u16::from_be_bytes(
            actual[sni.end + 2..sni.end + 4].try_into().unwrap(),
        ));
        moved[sni.start - 9..sni.end + 4 + following_len].rotate_left(sni.len() + 9);
        let moved_sni = r2o_core::tls::complete_sni(&moved).unwrap();
        assert_eq!(&moved[moved_sni.clone()], host.as_bytes());
        assert_ne!(moved_sni.start, sni.start);
        input.payload = &moved;
        assert_eq!(plan.apply(&input).unwrap_err().kind(), "mixed-input");
    }
}
