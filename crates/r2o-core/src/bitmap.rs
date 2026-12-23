//! Компактная битовая карта фиксированного размера.
//!
//! Слова хранятся в `u64`, поэтому карта занимает один бит на элемент и
//! позволяет быстро находить непрерывный заполненный префикс.

/// Битовая карта из `WORDS` машинных слов по 64 бита.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bitmap<const WORDS: usize> {
    words: [u64; WORDS],
}

impl<const WORDS: usize> Default for Bitmap<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> Bitmap<WORDS> {
    /// Создать пустую карту.
    pub const fn new() -> Self {
        Self { words: [0; WORDS] }
    }

    /// Очистить все биты.
    pub fn clear(&mut self) {
        self.words = [0; WORDS];
    }

    /// Установить бит; вернуть `true`, если он ранее не был установлен.
    ///
    /// Индекс за пределами карты игнорируется без паники.
    pub fn insert(&mut self, index: usize) -> bool {
        let Some(word) = self.words.get_mut(index / 64) else {
            return false;
        };
        let mask = 1_u64 << (index % 64);
        let was_set = *word & mask != 0;
        *word |= mask;
        !was_set
    }

    /// Проверить бит по индексу; индекс за пределами карты считается пустым.
    pub fn contains(&self, index: usize) -> bool {
        self.words
            .get(index / 64)
            .is_some_and(|word| word & (1_u64 << (index % 64)) != 0)
    }

    /// Длина непрерывного заполненного префикса, начиная с нулевого бита.
    pub fn filled_prefix(&self) -> usize {
        let mut filled = 0;
        for &word in &self.words {
            if word == u64::MAX {
                filled += 64;
                continue;
            }
            filled += (!word).trailing_zeros() as usize;
            break;
        }
        filled
    }

    /// Все ли биты в диапазоне `0..bits` установлены.
    pub fn contains_prefix(&self, bits: usize) -> bool {
        self.filled_prefix() >= bits
    }

    /// Число установленных битов.
    pub fn count_ones(&self) -> usize {
        self.words
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::Bitmap;

    #[test]
    fn битовая_карта_хранит_биты_и_считает_непрерывный_префикс() {
        let mut bits = Bitmap::<4>::new();
        assert_eq!(bits.filled_prefix(), 0);
        assert!(bits.insert(0));
        assert!(!bits.insert(0));
        assert!(bits.contains(0));
        assert_eq!(bits.filled_prefix(), 1);
        for index in 1..64 {
            assert!(bits.insert(index));
        }
        assert_eq!(bits.filled_prefix(), 64);
        assert!(bits.insert(64));
        assert_eq!(bits.filled_prefix(), 65);
        assert_eq!(bits.count_ones(), 65);
        assert!(bits.contains_prefix(65));
        assert!(!bits.contains_prefix(66));
        assert!(!bits.insert(256));
        assert!(!bits.contains(256));
        bits.clear();
        assert_eq!(bits.count_ones(), 0);
        assert_eq!(bits.filled_prefix(), 0);
    }

    #[test]
    fn битовая_карта_не_переполняет_последнее_слово_за_пределами_диапазона() {
        let mut bits = Bitmap::<1>::new();
        for index in 0..63 {
            assert!(bits.insert(index));
        }
        assert_eq!(bits.filled_prefix(), 63);
        assert!(!bits.contains_prefix(64));
        assert!(bits.insert(63));
        assert_eq!(bits.filled_prefix(), 64);
    }

    #[test]
    fn компактная_раскладка_битовых_карт() {
        assert_eq!(std::mem::size_of::<Bitmap<1>>(), 8);
        assert_eq!(std::mem::size_of::<Bitmap<32>>(), 256);
        assert_eq!(std::mem::size_of::<Bitmap<128>>(), 1024);
        assert_eq!(
            std::mem::align_of::<Bitmap<32>>(),
            std::mem::align_of::<u64>()
        );
    }
}
