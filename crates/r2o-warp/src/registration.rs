use serde::{Deserialize, Deserializer, de::Error};
use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) fn ipv4<'de, D: Deserializer<'de>>(input: D) -> Result<Ipv4Addr, D::Error> {
    let value = String::deserialize(input)?;
    address_part(&value, 32)
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| D::Error::custom("API WARP вернул неверный IPv4"))
}

pub(crate) fn ipv6<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Ipv6Addr>, D::Error> {
    let value = Option::<String>::deserialize(input)?;
    value
        .as_deref()
        .filter(|text| !text.is_empty())
        .map(|value| {
            address_part(value, 128)
                .and_then(|text| text.parse().ok())
                .ok_or_else(|| D::Error::custom("API WARP вернул неверный IPv6"))
        })
        .transpose()
}

fn address_part(text: &str, max_prefix: u8) -> Option<&str> {
    match text.split_once('/') {
        Some((address, prefix))
            if prefix
                .parse::<u8>()
                .is_ok_and(|prefix| prefix <= max_prefix) =>
        {
            Some(address)
        }
        Some(_) => None,
        None => Some(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Response {
        #[serde(deserialize_with = "ipv4")]
        ip4: Ipv4Addr,
        #[serde(default, deserialize_with = "ipv6")]
        ip6: Option<Ipv6Addr>,
    }

    #[test]
    fn registration_accepts_ips_and_interface_prefixes() {
        let response: Response =
            serde_json::from_str(r#"{"ip4":"172.16.0.5/32","ip6":"2606:4700:110::9/128"}"#)
                .unwrap();
        assert_eq!(response.ip4, Ipv4Addr::new(172, 16, 0, 5));
        assert_eq!(response.ip6.unwrap().to_string(), "2606:4700:110::9");
        let omitted: Response = serde_json::from_str(r#"{"ip4":"172.16.0.5"}"#).unwrap();
        assert!(omitted.ip6.is_none());
        assert!(serde_json::from_str::<Response>(r#"{"ip4":"172.16.0.5/128"}"#).is_err());
    }
}
