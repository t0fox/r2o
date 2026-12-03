//! Случайные байты от системного источника для QUIC и идентификаторов планов.

/// Заполнить весь буфер или вернуть ошибку. Пустой буфер считается заполненным.
pub fn fill_exact(bytes: &mut [u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    getrandom::getrandom(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::fill_exact;

    #[test]
    fn fill_exact_matches_c_random_contract() {
        assert!(fill_exact(&mut []));

        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        assert!(fill_exact(&mut first));
        assert!(fill_exact(&mut second));
        assert_ne!(first, second, "два вызова дали одинаковые 256 бит");
        assert!(first.iter().any(|byte| *byte != 0));
    }
}
