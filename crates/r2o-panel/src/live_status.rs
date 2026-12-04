use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::ser::{CharEscape, CompactFormatter, Formatter};
use serde_json::{Map, Value};
use std::fmt;
use std::io;

pub(crate) fn parse(raw: &[u8], omit_catalog: bool) -> Option<Value> {
    if omit_catalog {
        return serde_json::from_slice::<StatusWithoutCatalog>(raw)
            .ok()
            .map(|status| Value::Object(status.0));
    }
    let value: Value = serde_json::from_slice(raw).ok()?;
    value.is_object().then_some(value)
}

pub(crate) fn check_json_value(raw: &[u8]) -> Option<()> {
    serde_json::from_slice::<DiscardJson>(raw).ok()?;
    Some(())
}

pub(crate) fn encode_large_status(value: &Value, capacity: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(capacity);
    write_value(&mut body, value, &mut CompactFormatter)?;
    Ok(body)
}

pub(crate) struct IndexedBoxes(Vec<u8>);

impl IndexedBoxes {
    pub(crate) fn validate(bytes: Vec<u8>) -> Option<Self> {
        // Проверяем массив с теми же ограничениями JSON, что и при разборе в Value.
        if bytes.first() != Some(&b'[') {
            return None;
        }
        check_json_value(&bytes)?;
        Some(Self(bytes))
    }
}

pub(crate) fn encode_status_with_boxes(
    fields: &Map<String, Value>,
    boxes: IndexedBoxes,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(boxes.0.len() + 16 * 1024);
    write_object(
        &mut body,
        fields,
        &mut CompactFormatter,
        |body, key, value, formatter| {
            if key == "knowledge"
                && let Some(knowledge) = value.as_object()
            {
                write_object(body, knowledge, formatter, |body, key, value, formatter| {
                    if key == "boxes" {
                        body.extend_from_slice(&boxes.0);
                        Ok(())
                    } else {
                        write_value(body, value, formatter)
                    }
                })
            } else {
                write_value(body, value, formatter)
            }
        },
    )?;
    Ok(body)
}

pub(crate) fn write_object(
    body: &mut Vec<u8>,
    fields: &Map<String, Value>,
    formatter: &mut CompactFormatter,
    mut write_field: impl FnMut(&mut Vec<u8>, &str, &Value, &mut CompactFormatter) -> io::Result<()>,
) -> io::Result<()> {
    formatter.begin_object(body)?;
    for (index, (key, value)) in fields.iter().enumerate() {
        formatter.begin_object_key(body, index == 0)?;
        serde_json::to_writer(&mut *body, key)?;
        formatter.end_object_key(body)?;
        formatter.begin_object_value(body)?;
        write_field(body, key, value, formatter)?;
        formatter.end_object_value(body)?;
    }
    formatter.end_object(body)
}

fn write_value(
    body: &mut Vec<u8>,
    value: &Value,
    formatter: &mut CompactFormatter,
) -> io::Result<()> {
    match value {
        Value::Array(values) => {
            formatter.begin_array(body)?;
            for (index, value) in values.iter().enumerate() {
                formatter.begin_array_value(body, index == 0)?;
                write_value(body, value, formatter)?;
                formatter.end_array_value(body)?;
            }
            formatter.end_array(body)
        }
        Value::Object(fields) => {
            write_object(body, fields, formatter, |body, _, value, formatter| {
                write_value(body, value, formatter)
            })
        }
        Value::String(value) if value.len() >= 1024 => {
            write_long_string(body, value.as_bytes(), formatter)
        }
        _ => serde_json::to_writer(body, value).map_err(Into::into),
    }
}

fn write_long_string(
    body: &mut Vec<u8>,
    mut bytes: &[u8],
    formatter: &mut CompactFormatter,
) -> io::Result<()> {
    formatter.begin_string(body)?;
    // Переносим обычные байты группами. Экранирование выполняет форматтер serde_json.
    while let Some(offset) = bytes
        .iter()
        .position(|&byte| matches!(byte, 0..=31 | b'"' | b'\\'))
    {
        body.extend_from_slice(&bytes[..offset]);
        let escape = match bytes[offset] {
            b'"' => CharEscape::Quote,
            b'\\' => CharEscape::ReverseSolidus,
            b'\x08' => CharEscape::Backspace,
            b'\t' => CharEscape::Tab,
            b'\n' => CharEscape::LineFeed,
            b'\x0c' => CharEscape::FormFeed,
            b'\r' => CharEscape::CarriageReturn,
            byte => CharEscape::AsciiControl(byte),
        };
        formatter.write_char_escape(body, escape)?;
        bytes = &bytes[offset + 1..];
    }
    body.extend_from_slice(bytes);
    formatter.end_string(body)
}

struct StatusWithoutCatalog(Map<String, Value>);

impl<'de> Deserialize<'de> for StatusWithoutCatalog {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(StatusVisitor)
    }
}

struct StatusVisitor;

impl<'de> Visitor<'de> for StatusVisitor {
    type Value = StatusWithoutCatalog;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("объект состояния контроллера")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
        let mut status = Map::new();
        while let Some(key) = source.next_key::<String>()? {
            let value = match key.as_str() {
                "boxes" | "groups" => {
                    source.next_value::<DiscardJson>()?;
                    Value::Null
                }
                _ => source.next_value::<Value>()?,
            };
            status.insert(key, value);
        }
        Ok(StatusWithoutCatalog(status))
    }
}

// Валидируем строки, числа и вложенность тем же десериализатором, что и Value.
struct DiscardJson;

impl<'de> Deserialize<'de> for DiscardJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DiscardVisitor)
    }
}

struct DiscardVisitor;

impl<'de> Visitor<'de> for DiscardVisitor {
    type Value = DiscardJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("значение JSON")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(DiscardJson)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
        while source.next_element::<DiscardJson>()?.is_some() {}
        Ok(DiscardJson)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
        while source.next_entry::<DiscardJson, DiscardJson>()?.is_some() {}
        Ok(DiscardJson)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn большая_сводка_кодируется_как_обычный_json() {
        let escaped: String = (0..=31).map(char::from).collect();
        let escaped = format!("{}я🚀\"\\{}", "a".repeat(1500), escaped);
        let value = serde_json::json!({
            "данные": [escaped, "б".repeat(3000), true, null, 4294967296u64, 0.125],
            "\"ключ": {"массив": [], "объект": {}, "текст": "\"\\"}
        });
        assert_eq!(
            encode_large_status(&value, 4096).unwrap(),
            serde_json::to_vec(&value).unwrap()
        );
    }

    #[test]
    fn пропуск_каталога_сохраняет_проверку_json() {
        for raw in [
            br#"{"boxes":[{"k":"\uD800"}]}"#.as_slice(),
            b"{\"boxes\":[\"\xff\"]}",
            br#"{"groups":[1e400]}"#,
            br#"{"boxes":[{},],"probes_used":8}"#,
            br#"{"boxes":[]}{"groups":[]}"#,
        ] {
            assert!(parse(raw, false).is_none());
            assert!(parse(raw, true).is_none());
        }
        let nested = format!("{{\"boxes\":{}0{}}}", "[".repeat(128), "]".repeat(128));
        assert!(parse(nested.as_bytes(), false).is_none());
        assert!(parse(nested.as_bytes(), true).is_none());
    }

    #[test]
    fn пропуск_каталога_оставляет_остальное_состояние() {
        let raw = br#"{"bo\u0078es":[{"a":[null,true,-4,18446744073709551615,1.5,"\uD83D\uDE80"]}],"more":{"boxes":[1]},"boxes":[{}],"probes_used":8}"#;
        let mut expected = parse(raw, false).unwrap();
        expected["boxes"] = Value::Null;
        assert_eq!(parse(raw, true), Some(expected));
    }
}
