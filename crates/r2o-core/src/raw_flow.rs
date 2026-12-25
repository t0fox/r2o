//! Идентификаторы проводов для наблюдения за непрозрачным клиентским трафиком. Образцы содержат
//! дайджест одного пакета, а не байты его приложения.
use crate::control::{Frame, KEY_LEN, encode_frame, valid_flow_key};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const EVENT_RAW_MEASURED: u16 = 0x0023;
pub const EVENT_RAW_RESULT: u16 = 0x0024;
pub const EVENT_RAW_UDP_REPEAT: u16 = 0x0025;
pub const COMMAND_RAW_TRIAL: u16 = 0x00b1;
pub const SHAPE_RAW_TCP: u8 = 16;
pub const SAMPLE_MIN: usize = 16;
pub const SAMPLE_MAX: usize = 1460;
pub const MAX_ACTIVE: usize = 4;
pub const LEASE: Duration = Duration::from_secs(12);
pub const REPEAT_MIN: Duration = Duration::from_millis(150);
pub const RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Setting {
    Enabled,
    Disabled,
    Invalid,
}

impl Setting {
    pub fn from_env() -> Self {
        Self::parse(std::env::var_os("R2O_RAW_DISCOVERY").as_deref())
    }

    pub fn parse(value: Option<&OsStr>) -> Self {
        match value.map(OsStr::as_encoded_bytes) {
            None | Some(b"") | Some(b"1") => Self::Enabled,
            Some(b"0") => Self::Disabled,
            Some(_) => Self::Invalid,
        }
    }

    pub fn requested(self) -> bool {
        self == Self::Enabled
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Enabled => None,
            Self::Disabled => Some("disabled-config"),
            Self::Invalid => Some("invalid-config"),
        }
    }
}

#[cfg(test)]
mod setting_tests {
    use super::*;

    #[test]
    fn default_and_explicit_raw_values() {
        for (value, expected, reason) in [
            (None, Setting::Enabled, None),
            (Some(""), Setting::Enabled, None),
            (Some("1"), Setting::Enabled, None),
            (Some("0"), Setting::Disabled, Some("disabled-config")),
            (Some("yes"), Setting::Invalid, Some("invalid-config")),
            (Some(" 1 "), Setting::Invalid, Some("invalid-config")),
        ] {
            let setting = Setting::parse(value.map(OsStr::new));
            assert_eq!(setting, expected, "{value:?}");
            assert_eq!(setting.requested(), reason.is_none());
            assert_eq!(setting.reason(), reason);
        }
    }

    #[cfg(unix)]
    #[test]
    fn malformed_environment_is_invalid_not_absent() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            Setting::parse(Some(OsStr::from_bytes(b"\xff"))),
            Setting::Invalid
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Profile {
    pub length: u16,
    pub tcp: u8,
    pub digest: [u8; 32],
}

impl Profile {
    pub const WIDTH: usize = 35;

    pub fn of(bytes: &[u8], tcp: u8) -> Option<Self> {
        if !(SAMPLE_MIN..=SAMPLE_MAX).contains(&bytes.len()) || tcp > 2 {
            return None;
        }
        Some(Self {
            length: bytes.len() as u16,
            tcp,
            digest: Sha256::digest(bytes).into(),
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [hi, lo, tcp, rest @ ..] = bytes else {
            return None;
        };
        let length = u16::from_be_bytes([*hi, *lo]);
        let digest: [u8; 32] = rest.try_into().ok()?;
        ((SAMPLE_MIN..=SAMPLE_MAX).contains(&usize::from(length)) && *tcp <= 2 && digest != [0; 32])
            .then_some(Self {
                length,
                tcp: *tcp,
                digest,
            })
    }

    pub fn encode(self) -> [u8; Self::WIDTH] {
        let mut out = [0; Self::WIDTH];
        out[..2].copy_from_slice(&self.length.to_be_bytes());
        out[2] = self.tcp;
        out[3..].copy_from_slice(&self.digest);
        out
    }

    pub fn tcp_split(self, id: [u8; 16], cut: u16) -> crate::plan::Plan {
        crate::plan::Plan {
            schema: 1,
            minexec: 1,
            id,
            transport: 6,
            splits: vec![crate::plan::Split {
                anchor: 0,
                offset: cut as i16,
            }]
            .into(),
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub key: [u8; KEY_LEN],
    pub client_is_low: bool,
    pub epoch: [u8; 16],
    pub generation: u64,
    pub measurement: u64,
    pub seq: u32,
    pub profile: Profile,
    /// Только позиция. Ни один префикс, метка протокола или данные приложения не покидают путь
    /// данных.
    pub cut: u16,
}

impl Sample {
    const HEAD: usize = KEY_LEN + 1 + 16 + 8 + 8 + 4;
    pub const LEGACY_WIDTH: usize = Self::HEAD + Profile::WIDTH;
    pub const WIDTH: usize = Self::LEGACY_WIDTH + 2;

    pub fn encode(self) -> [u8; Self::WIDTH] {
        let mut out = [0; Self::WIDTH];
        out[..KEY_LEN].copy_from_slice(&self.key);
        let rest = &mut out[KEY_LEN..];
        rest[0] = u8::from(self.client_is_low);
        rest[1..17].copy_from_slice(&self.epoch);
        rest[17..25].copy_from_slice(&self.generation.to_be_bytes());
        rest[25..33].copy_from_slice(&self.measurement.to_be_bytes());
        rest[33..37].copy_from_slice(&self.seq.to_be_bytes());
        rest[37..37 + Profile::WIDTH].copy_from_slice(&self.profile.encode());
        out[Self::LEGACY_WIDTH..].copy_from_slice(&self.cut.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let legacy_udp = bytes.len() == Self::LEGACY_WIDTH && bytes[37] == 17;
        if bytes.len() != Self::WIDTH && !legacy_udp {
            return None;
        }
        let key = bytes[..KEY_LEN].try_into().ok()?;
        if !valid_flow_key(&key) {
            return None;
        }
        let rest = &bytes[KEY_LEN..];
        let client_is_low = match rest[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let epoch: [u8; 16] = rest[1..17].try_into().ok()?;
        let generation = u64::from_be_bytes(rest[17..25].try_into().ok()?);
        let measurement = u64::from_be_bytes(rest[25..33].try_into().ok()?);
        let seq = u32::from_be_bytes(rest[33..37].try_into().ok()?);
        let profile = Profile::decode(&bytes[Self::HEAD..Self::LEGACY_WIDTH])?;
        let cut = if legacy_udp {
            0
        } else {
            u16::from_be_bytes(bytes[Self::LEGACY_WIDTH..].try_into().ok()?)
        };
        if (key[37] == 6 && !(1..profile.length).contains(&cut)) || (key[37] == 17 && cut != 0) {
            return None;
        }
        if epoch == [0; 16]
            || generation == 0
            || measurement == 0
            || (key[37] == 17 && (seq != 0 || profile.tcp != 0))
        {
            return None;
        }
        Some(Self {
            key,
            client_is_low,
            epoch,
            generation,
            measurement,
            seq,
            profile,
            cut,
        })
    }

    pub fn compatible_retry(self, other: Self) -> bool {
        let client = |s: Self| {
            let i = if s.client_is_low { 1 } else { 17 };
            <[u8; 16]>::try_from(&s.key[i..i + 16]).unwrap()
        };
        self.key[37] == 6
            && other.key[37] == 6
            && self.epoch == other.epoch
            && self.server() == other.server()
            && client(self) == client(other)
            && self.profile == other.profile
            && self.cut == other.cut
            && (self.key != other.key || self.generation != other.generation)
    }

    pub fn server(self) -> SocketAddr {
        let (ip_start, port_start) = if self.client_is_low {
            (17, 35)
        } else {
            (1, 33)
        };
        let address: [u8; 16] = self.key[ip_start..ip_start + 16].try_into().unwrap();
        let ip = if self.key[0] == 4 {
            IpAddr::from(<[u8; 4]>::try_from(&address[..4]).unwrap())
        } else {
            IpAddr::from(address)
        };
        SocketAddr::new(
            ip,
            u16::from_be_bytes(self.key[port_start..port_start + 2].try_into().unwrap()),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trial {
    pub sample: Sample,
    pub token: [u8; 16],
    pub plan: [u8; 16],
}

impl Trial {
    const WIDTH: usize = Sample::WIDTH + 32;

    fn encode(self) -> [u8; Self::WIDTH] {
        let mut out = [0; Self::WIDTH];
        out[..Sample::WIDTH].copy_from_slice(&self.sample.encode());
        out[Sample::WIDTH..Sample::WIDTH + 16].copy_from_slice(&self.token);
        out[Sample::WIDTH + 16..].copy_from_slice(&self.plan);
        out
    }

    pub fn frame(self) -> Result<Vec<u8>, &'static str> {
        encode_frame(COMMAND_RAW_TRIAL, &self.encode())
    }

    pub fn from_frame(frame: &Frame) -> Option<Self> {
        (frame.kind == COMMAND_RAW_TRIAL).then_some(())?;
        Self::decode(&frame.body)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIDTH {
            return None;
        }
        let sample = Sample::decode(&bytes[..Sample::WIDTH])?;
        let token = bytes[Sample::WIDTH..Sample::WIDTH + 16].try_into().ok()?;
        let plan = bytes[Sample::WIDTH + 16..].try_into().ok()?;
        (token != [0; 16] && plan != [0; 16]).then_some(Self {
            sample,
            token,
            plan,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResultKind {
    Executed = 1,
    TransportAck = 2,
    ServerReply = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub trial: Trial,
    pub execution: u64,
    pub kind: ResultKind,
}

impl Report {
    const WIDTH: usize = Trial::WIDTH + 9;

    pub fn encode(self) -> [u8; Self::WIDTH] {
        let mut out = [0; Self::WIDTH];
        out[..Trial::WIDTH].copy_from_slice(&self.trial.encode());
        out[Trial::WIDTH..Trial::WIDTH + 8].copy_from_slice(&self.execution.to_be_bytes());
        out[Trial::WIDTH + 8] = self.kind as u8;
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIDTH {
            return None;
        }
        let trial = Trial::decode(&bytes[..Trial::WIDTH])?;
        let execution = u64::from_be_bytes(bytes[Trial::WIDTH..Trial::WIDTH + 8].try_into().ok()?);
        let kind = match bytes[Trial::WIDTH + 8] {
            1 => ResultKind::Executed,
            2 if trial.sample.key[37] == 6 => ResultKind::TransportAck,
            3 if trial.sample.key[37] == 6 => ResultKind::ServerReply,
            _ => return None,
        };
        (execution != 0).then_some(Self {
            trial,
            execution,
            kind,
        })
    }
}
