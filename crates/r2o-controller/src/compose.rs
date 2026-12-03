//! Стабильные идентификаторы бинарных планов Discovery.

/// Записать FNV-1a от контейнера с нулевым REC_ID в виде `plan-xxxxxxxx`.
/// Одноимённая запись длиной 16 байт должна следовать за заголовком TLV.
pub fn r2o_plan_tlv_stamp_ident(tlv: &mut [u8]) -> Result<[u8; 16], String> {
    const REC_ID: u16 = 0x0001;
    if tlv.len() < 32 {
        return Err("план короче записи идентификатора".into());
    }
    if u16::from_be_bytes([tlv[12], tlv[13]]) != REC_ID
        || u16::from_be_bytes([tlv[14], tlv[15]]) != 16
    {
        return Err("запись идентификатора плана не на месте".into());
    }
    let mut hash: u32 = 2_166_136_261;
    for byte in tlv.iter() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    let text = format!("plan-{hash:08x}");
    let mut id = [0_u8; 16];
    let length = text.len().min(id.len());
    id[..length].copy_from_slice(&text.as_bytes()[..length]);
    tlv[16..32].copy_from_slice(&id);
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::r2o_plan_tlv_stamp_ident;

    fn plan() -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(b"R2OP\0\x01\0\x01\0\0\0\x01\0\x01\0\x10");
        bytes
    }

    #[test]
    fn stamps_stable_id_and_preserves_header() {
        let original = plan();
        let mut stamped = original;
        let id = r2o_plan_tlv_stamp_ident(&mut stamped).unwrap();
        assert_eq!(&id, b"plan-08e8674a\0\0\0");
        assert_eq!(&stamped[..16], &original[..16]);
        assert_eq!(&stamped[16..], &id);
    }

    #[test]
    fn rejects_missing_or_incorrect_ident_record() {
        assert!(r2o_plan_tlv_stamp_ident(&mut [0; 31]).is_err());
        let mut wrong_type = plan();
        wrong_type[13] = 2;
        assert!(r2o_plan_tlv_stamp_ident(&mut wrong_type).is_err());
        let mut wrong_length = plan();
        wrong_length[15] = 15;
        assert!(r2o_plan_tlv_stamp_ident(&mut wrong_length).is_err());
    }
}
