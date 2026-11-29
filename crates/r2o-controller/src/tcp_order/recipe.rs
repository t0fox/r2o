//! Portable parameters of a single measured split inside the server name.
use super::{DiscoveryTarget, Layout, measured_sni};
use crate::discovery::generated_recipe::GeneratedRecipe;
use serde::de::{Error, MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Anchor {
    Start = 1,
    Middle = 2,
    End = 3,
}

impl Anchor {
    pub(super) fn position(self, range: &std::ops::Range<usize>) -> usize {
        match self {
            Self::Start => range.start,
            Self::Middle => range.start + range.len() / 2,
            Self::End => range.end,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    Forward = 1,
    Reverse = 2,
    Mixed = 3,
}

const VERSION: u8 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    #[serde(default = "legacy_version")]
    v: u8,
    pace: u16,
    offset: i16,
    anchor: Anchor,
    order: Order,
}

fn legacy_version() -> u8 {
    VERSION
}

impl TryFrom<Descriptor> for Recipe {
    type Error = &'static str;

    fn try_from(d: Descriptor) -> Result<Self, Self::Error> {
        if d.v != VERSION {
            return Err("unknown recipe version");
        }
        Self::new(u32::from(d.pace), d.offset, d.anchor, d.order).ok_or("invalid recipe")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipe(u64);

#[derive(Clone, Copy)]
struct Measured {
    pace: u16,
    offset: i16,
    anchor: Anchor,
    order: Order,
}

impl Serialize for Recipe {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{:016x}", self.id()))
    }
}
impl<'de> Deserialize<'de> for Recipe {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V1;
        impl<'de> Visitor<'de> for V1 {
            type Value = Recipe;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a versioned 16-digit recipe ID or legacy descriptor")
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Recipe, E> {
                let bad = || E::custom("invalid recipe ID");
                if s.len() != 16
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(bad());
                }
                let id = u64::from_str_radix(s, 16).map_err(|_| bad())?;
                let r = Recipe(id);
                let measured = r.measured().ok_or_else(bad)?;
                // Повторная упаковка проверяет резервные биты и допустимость параметров.
                Recipe::new(
                    u32::from(measured.pace),
                    measured.offset,
                    measured.anchor,
                    measured.order,
                )
                .filter(|decoded| *decoded == r)
                .ok_or_else(bad)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Recipe, A::Error> {
                Descriptor::deserialize(MapAccessDeserializer::new(map))?
                    .try_into()
                    .map_err(A::Error::custom)
            }
        }
        d.deserialize_any(V1)
    }
}

pub(crate) fn compatible_profile(shape: u8, profile: u8) -> bool {
    use r2k_core::control::{
        SHAPE_LEGACY, SHAPE_MODERN, r2k_link_shape_tcp_base, r2k_link_shape_tcp_profile,
    };
    let embedded = r2k_link_shape_tcp_profile(shape);
    matches!(r2k_link_shape_tcp_base(shape), SHAPE_LEGACY | SHAPE_MODERN)
        && matches!(profile, 1 | 2)
        && (embedded == 0 || embedded == profile)
}

impl Recipe {
    pub(super) fn new(pace: u32, offset: i16, anchor: Anchor, order: Order) -> Option<Self> {
        if pace > 60_000
            || !(-252..=252).contains(&offset)
            || (anchor == Anchor::Start && offset <= 0)
            || (anchor == Anchor::End && offset >= 0)
        {
            return None;
        }
        Some(Self(
            (u64::from(VERSION) << 56)
                | ((anchor as u64) << 48)
                | ((order as u64) << 40)
                | (u64::from(offset as u16) << 24)
                | u64::from(pace),
        ))
    }

    pub fn id(self) -> u64 {
        self.0
    }

    pub fn from_generated(recipe: GeneratedRecipe) -> Self {
        Self(recipe.id())
    }

    pub fn generated(self) -> Option<GeneratedRecipe> {
        GeneratedRecipe::from_id(self.0)
    }

    fn measured(self) -> Option<Measured> {
        if (self.0 >> 56) as u8 != VERSION {
            return None;
        }
        let anchor = match (self.0 >> 48) as u8 {
            1 => Anchor::Start,
            2 => Anchor::Middle,
            3 => Anchor::End,
            _ => return None,
        };
        let order = match (self.0 >> 40) as u8 {
            1 => Order::Forward,
            2 => Order::Reverse,
            3 => Order::Mixed,
            _ => return None,
        };
        Some(Measured {
            pace: self.0 as u16,
            offset: (self.0 >> 24) as i16,
            anchor,
            order,
        })
    }

    /// Параметры только для компактного чтения в панели. Они не участвуют
    /// в выборе и не меняют материализацию рецепта.
    pub fn pace_us(self) -> Option<u16> {
        self.measured().map(|fields| fields.pace)
    }

    pub fn offset(self) -> Option<i16> {
        self.measured().map(|fields| fields.offset)
    }

    pub fn anchor_name(self) -> Option<&'static str> {
        Some(match self.measured()?.anchor {
            Anchor::Start => "start",
            Anchor::Middle => "middle",
            Anchor::End => "end",
        })
    }

    pub fn order_name(self) -> Option<&'static str> {
        Some(match self.measured()?.order {
            Order::Forward => "forward",
            Order::Reverse => "reverse",
            Order::Mixed => "mixed",
        })
    }

    pub fn materialize(
        self,
        target: &DiscoveryTarget,
        hello: &[u8],
        send_cap: usize,
    ) -> Option<String> {
        Self::materializer(target, hello, send_cap)?(self)
    }

    /// Reuse the current ClientHello and send cap when checking several recipes.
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
        if !r2k_core::plan::TcpOrder::valid_scope(endpoint, &target.host) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use r2k_core::control::{SHAPE_MODERN, SHAPE_MODERN_TS};
    use r2k_core::plan::Plan;

    #[test]
    fn wire_identity_is_canonical_and_legacy_parameters_are_checked() {
        let legacy = r#"{"pace":60000,"offset":-1,"anchor":"middle","order":"mixed"}"#;
        let r: Recipe = serde_json::from_str(legacy).unwrap();
        let wire = serde_json::to_string(&r).unwrap();
        assert_eq!(wire, r#""010203ffff00ea60""#);
        assert_eq!(serde_json::from_str::<Recipe>(&wire).unwrap(), r);
        assert_eq!(std::mem::size_of::<Recipe>(), 8);
        for bad in [
            wire.to_uppercase(),
            wire.replace("0102", "0202"),
            wire.replace("00ea", "01ea"),
            wire.replace("0102", "0104"),
            wire.replace("0203", "0200"),
            wire.replace("ea60", "ea61"),
            wire.replace("ea60", "ea6"),
            legacy.replace("60000", "65536"),
            legacy.replace("-1", "-253"),
            legacy.replace("middle", "start"),
            legacy.replace("-1", "0").replace("middle", "end"),
            legacy.replace("\"pace\":60000,", ""),
            legacy.replace("\"offset\":-1,", ""),
            legacy.replace("\"anchor\":\"middle\",", ""),
            legacy.replace(",\"order\":\"mixed\"", ""),
            legacy.replace("{", "{\"v\":2,"),
            legacy.replace("{", "{\"extra\":1,"),
        ] {
            assert!(serde_json::from_str::<Recipe>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remeasures_all_orders_and_anchors_with_fresh_lengths_and_caps() {
        for name in ["a.test", "much-longer-server-name.example"] {
            let mut target = DiscoveryTarget {
                family: 4,
                shape: SHAPE_MODERN,
                tcp_profile: 1,
                host: name.into(),
                endpoint: "192.0.2.1:443".into(),
            };
            let hello = crate::hello::modern_client_hello(name).unwrap();
            let sni = r2k_core::tls::complete_sni(&hello).unwrap();
            for (anchor, offset, expected) in [
                (Anchor::Start, 1, sni.start + 1),
                (Anchor::Middle, 0, sni.start + sni.len() / 2),
                (Anchor::End, -1, sni.end - 1),
            ] {
                for (order, parts) in [
                    (Order::Forward, &[1, 2][..]),
                    (Order::Reverse, &[2, 1][..]),
                    (Order::Mixed, &[1, 3, 2][..]),
                ] {
                    let r = Recipe::new(56, offset, anchor, order).unwrap();
                    let text = r.materialize(&target, &hello, 1331).unwrap();
                    let plan =
                        Plan::parse(&crate::plan_text::compile_text(&text).unwrap()).unwrap();
                    assert_eq!(plan.tcp_order.as_ref().unwrap().segments, parts);
                    assert_eq!(plan.splits[0].offset as usize, expected);
                    assert_eq!(plan.splits.len(), if order == Order::Mixed { 2 } else { 1 });
                    if order == Order::Mixed {
                        assert_eq!(plan.splits[1].offset as usize, sni.end);
                    }
                    assert_eq!(plan.segment_size, 1231);
                    assert_eq!(plan.pace_us, 56);
                    assert_eq!(plan.tcp_order.unwrap().host, name);
                }
            }
            let r = Recipe::new(0, 0, Anchor::Middle, Order::Mixed).unwrap();
            for cap in [1, 100, 101, usize::MAX] {
                assert!(r.materialize(&target, &hello, cap).is_none());
            }
            assert!(
                r.materialize(&target, &hello[..hello.len() / 2], 1500)
                    .is_none()
            );
            assert!(r.materialize(&target, &vec![0; 16_385], 1500).is_none());
            target.shape = SHAPE_MODERN_TS;
            assert!(r.materialize(&target, &hello, 1500).is_none());
            target.shape = SHAPE_MODERN;
            target.family = 6;
            assert!(r.materialize(&target, &hello, 1500).is_none());
            target.family = 4;
            target.host = "another.test".into();
            assert!(r.materialize(&target, &hello, 1500).is_none());
        }
    }
}
