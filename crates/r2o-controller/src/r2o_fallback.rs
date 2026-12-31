//! Запасной список core/compose.c актуального r2o.

use crate::classify::Poison;
use std::fmt::Write as _;

pub struct MeasuredArmFailure {
    pub transport: u8,
    pub search_owned: bool,
    pub owned_fallback: bool,
    pub own_first: u8,
    pub after_cached: bool,
    pub arm_matches: bool,
    pub applied: bool,
    pub local_limit: bool,
    pub dropped_before: u32,
    pub dropped_after: u32,
    pub transport_established: bool,
}

impl MeasuredArmFailure {
    pub fn fallback_enabled(&self) -> bool {
        self.owned_fallback
            || self.transport == 6
                && self.search_owned
                && self.own_first != 2
                && self.after_cached
                && self.arm_matches
                && self.applied
                && !self.local_limit
                && self.dropped_before == self.dropped_after
                && self.transport_established
    }
}

pub struct ProbeCounts {
    pub raw: usize,
    pub candidates: usize,
}

impl ProbeCounts {
    pub fn remaining(&self, cap: usize) -> usize {
        cap.saturating_sub(self.candidates)
    }

    pub fn total(&self) -> usize {
        self.raw.saturating_add(self.candidates)
    }
}

/// C `fnv1a` (`core/sched.c:3574-3581`): полный FNV-1a 64 по тексту плана.
pub fn tried_key(text: &str) -> u64 {
    let mut hash = TriedHash::new();
    hash.write(text);
    hash.finish()
}

pub(crate) struct TriedHash {
    hash: u64,
}

impl TriedHash {
    pub(crate) fn new() -> Self {
        Self {
            hash: 1_469_598_103_934_665_603,
        }
    }

    /// Принимайте полные строки или весь текст, чтобы заголовок не мог пересекать записи.
    pub(crate) fn write(&mut self, text: &str) {
        self.write_bytes(text.as_bytes());
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.hash = (self.hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211);
        }
    }

    pub(crate) fn finish(self) -> u64 {
        self.hash
    }
}

const FIXED_SEQOVL_LENGTHS: [usize; 7] = [2, 4, 8, 16, 64, 336, 681];
const FIXED_SEQOVL_FIRST_ARM: usize = 23;

/// Возвращает первый вариант очереди для точного фиксированного наложения.
pub(crate) fn fixed_seqovl_arm(length: usize) -> Option<u8> {
    if length == 1 {
        return Some(4);
    }
    let position = FIXED_SEQOVL_LENGTHS
        .iter()
        .position(|&size| size == length)?;
    Some((FIXED_SEQOVL_FIRST_ARM + 2 * position) as u8)
}

/// Быстрый путь из первых 16 плеч и глубокий запас до всех 53 дескрипторов.
/// Фактический расход проб по-прежнему ограничен общим бюджетом вызывающего;
/// расширение лишь позволяет заменить бесполезные попытки совместимыми.
const FAST_FALLBACK_ARMS: usize = 16;
const MAX_FALLBACK_ARMS: usize = 53;

/// Семейство плеча по компактному номеру, без сборки текста программы.
fn fallback_arm_family(index: usize) -> Option<crate::discovery::outcomes::PlanFamily> {
    use crate::discovery::outcomes::PlanFamily;
    match index {
        0..=3 | 8 | 9 => Some(PlanFamily::MeasuredSplit),
        4 | 14 | 15 | 23..=36 => Some(PlanFamily::Seqovl),
        5..=7 | 10..=13 | 37..=52 => Some(PlanFamily::Fake),
        17..=22 => Some(PlanFamily::Composite),
        16 => Some(PlanFamily::Other),
        _ => None,
    }
}

fn fallback_order(
    preferred: Option<crate::discovery::outcomes::PlanFamily>,
    preferred_indices: &[u8],
    partial: bool,
) -> ([u8; MAX_FALLBACK_ARMS], usize) {
    use crate::discovery::outcomes::PlanFamily;
    fn push(order: &mut [u8; MAX_FALLBACK_ARMS], len: &mut usize, index: usize) {
        if *len < MAX_FALLBACK_ARMS {
            order[*len] = index as u8;
            *len += 1;
        }
    }
    fn pop_front(group: &mut [u8; MAX_FALLBACK_ARMS], len: &mut usize) -> Option<usize> {
        if *len == 0 {
            return None;
        }
        let index = usize::from(group[0]);
        group.copy_within(1..*len, 0);
        *len -= 1;
        Some(index)
    }
    let mut order = [0_u8; MAX_FALLBACK_ARMS];
    let mut order_len = 0_usize;
    for index in 0..FAST_FALLBACK_ARMS.min(MAX_FALLBACK_ARMS) {
        push(&mut order, &mut order_len, index);
    }
    // Ранее подтверждённые Outcomes дескрипторы глубокого запаса идут первыми,
    // но без генерации всех программ: текст собирается только при выборе.
    let mut history_front = [0_u8; MAX_FALLBACK_ARMS];
    let mut history_len = 0_usize;
    for &index in preferred_indices {
        let index = usize::from(index);
        if (FAST_FALLBACK_ARMS..MAX_FALLBACK_ARMS).contains(&index)
            && !history_front[..history_len].contains(&(index as u8))
        {
            history_front[history_len] = index as u8;
            history_len += 1;
        }
    }
    let mut groups = [[0_u8; MAX_FALLBACK_ARMS]; 4];
    let mut group_len = [0_usize; 4];
    for index in FAST_FALLBACK_ARMS..MAX_FALLBACK_ARMS {
        if history_front[..history_len].contains(&(index as u8)) {
            continue;
        }
        let slot = match fallback_arm_family(index) {
            Some(PlanFamily::Seqovl) => 0,
            Some(PlanFamily::Fake) => 1,
            Some(PlanFamily::Composite) => 2,
            _ => 3,
        };
        push(&mut groups[slot], &mut group_len[slot], index);
    }
    for &index in &history_front[..history_len] {
        push(&mut order, &mut order_len, usize::from(index));
    }
    // После частичного успеха разрешаем ограниченную проверку смежного
    // варианта того же семейства, затем при равном качестве пробуем другое.
    if partial && let Some(family) = preferred {
        let slot = match family {
            PlanFamily::Seqovl => Some(0),
            PlanFamily::Fake => Some(1),
            PlanFamily::Composite => Some(2),
            PlanFamily::Other => Some(3),
            _ => None,
        };
        if let Some(slot) = slot {
            for _ in 0..2 {
                if let Some(index) = pop_front(&mut groups[slot], &mut group_len[slot]) {
                    push(&mut order, &mut order_len, index);
                }
            }
        }
    }
    let family_slots: [usize; 4] = match preferred {
        Some(PlanFamily::Seqovl | PlanFamily::Composite) => [1, 0, 2, 3],
        Some(PlanFamily::Fake) => [0, 2, 1, 3],
        _ => [0, 1, 2, 3],
    };
    while group_len.iter().any(|&len| len != 0) {
        for slot in family_slots {
            if let Some(index) = pop_front(&mut groups[slot], &mut group_len[slot]) {
                push(&mut order, &mut order_len, index);
            }
        }
    }
    debug_assert_eq!(order_len, MAX_FALLBACK_ARMS);
    (order, order_len)
}

const FALLBACK_TRIED_CAP: usize = 128;

pub struct FallbackQueue {
    order: [u8; MAX_FALLBACK_ARMS],
    order_len: usize,
    tried: [u64; FALLBACK_TRIED_CAP],
    tried_len: usize,
}

impl FallbackQueue {
    fn from_parts(
        measured_tried: Option<u64>,
        tried: &[u64],
        preferred: Option<crate::discovery::outcomes::PlanFamily>,
        preferred_indices: &[u8],
        partial: bool,
    ) -> Self {
        let (order, order_len) = fallback_order(preferred, preferred_indices, partial);
        let mut queue = Self {
            order,
            order_len,
            tried: [0; FALLBACK_TRIED_CAP],
            tried_len: 0,
        };
        for &key in tried.iter().take(FALLBACK_TRIED_CAP) {
            queue.tried_push(key);
        }
        if let Some(key) = measured_tried {
            queue.tried_push(key);
        }
        queue
    }

    fn tried_contains(&self, key: u64) -> bool {
        self.tried[..self.tried_len].contains(&key)
    }

    fn tried_push(&mut self, key: u64) -> bool {
        if self.tried_contains(key) {
            return true;
        }
        if self.tried_len == FALLBACK_TRIED_CAP {
            return false;
        }
        self.tried[self.tried_len] = key;
        self.tried_len += 1;
        true
    }

    pub fn new(measured: &str) -> Self {
        Self::new_with_tried(measured, &[])
    }

    pub fn new_with_tried(measured: &str, tried: &[u64]) -> Self {
        Self::new_with_preferences(measured, tried, &[], false)
    }

    pub fn new_with_preferences(
        measured: &str,
        tried: &[u64],
        preferred_indices: &[u8],
        partial: bool,
    ) -> Self {
        Self::from_parts(
            Some(tried_key(measured)),
            tried,
            Some(crate::discovery::outcomes::PlanFamily::classify(measured)),
            preferred_indices,
            partial,
        )
    }

    pub fn new_owned_search() -> Self {
        Self::new_owned_search_with_tried(&[])
    }

    pub fn new_owned_search_with_tried(tried: &[u64]) -> Self {
        Self::new_owned_with_preferences(tried, &[], false)
    }

    pub fn new_owned_with_preferences(
        tried: &[u64],
        preferred_indices: &[u8],
        partial: bool,
    ) -> Self {
        Self::from_parts(None, tried, None, preferred_indices, partial)
    }

    pub fn next(&mut self, shape: u8, send_cap: usize) -> Option<String> {
        self.next_candidate(shape, send_cap).map(|(_, text)| text)
    }

    pub fn next_candidate(&mut self, shape: u8, send_cap: usize) -> Option<(u8, String)> {
        while self.order_len > 0 {
            let index = usize::from(self.order[0]);
            self.order.copy_within(1..self.order_len, 0);
            self.order_len -= 1;
            if index >= MAX_FALLBACK_ARMS {
                continue;
            }
            // Ленивая генерация ровно одного запрошенного кандидата: остальные
            // дескрипторы остаются компактными номерами в фиксированном массиве.
            let Some(text) = plan(index, shape, send_cap) else {
                continue;
            };
            let key = tried_key(&text);
            if self.tried_contains(key) || !self.tried_push(key) {
                continue;
            }
            return Some((index as u8, text));
        }
        None
    }

    pub fn prefer(
        &mut self,
        recipe: crate::discovery::generated_recipe::GeneratedRecipe,
        shape: u8,
        send_cap: usize,
    ) -> Option<String> {
        use crate::discovery::generated_recipe::GeneratedRecipe;
        let GeneratedRecipe::TcpQueue { index, .. } = recipe else {
            return None;
        };
        let candidate = recipe.materialize_tls(shape, send_cap)?;
        let key = tried_key(&candidate);
        if self.tried_contains(key) {
            return None;
        }
        let position = self.order[..self.order_len]
            .iter()
            .position(|entry| usize::from(*entry) == usize::from(index))?;
        self.order
            .copy_within(position + 1..self.order_len, position);
        self.order_len -= 1;
        if !self.tried_push(key) {
            return None;
        }
        Some(candidate)
    }
}

fn arm(index: usize) -> Option<Poison> {
    // Кусочная отправка идёт первой: она не портит поток для сервера и
    // решает самый частый случай — DPI, который не собирает короткие
    // сегменты. Остальные плечи сохраняют прежний порядок.
    if index < 4 {
        return Some(Poison {
            chunk: [8, 16, 32, 64][index],
            ..Poison::default()
        });
    }
    let index = index - 4;
    let mut a = Poison::default();
    match index {
        0 => a.seqovl = 1,
        1..=3 => {
            a.badsum = true;
            a.repeats = if index == 3 { 7 } else { 2 };
            a.gap_ms = [20, 80, 0][index - 1];
        }
        4 => a.disorder = true,
        5 => {
            a.disorder = true;
            a.disorder_pos = 2;
        }
        6 => {
            a.badsum = true;
            a.repeats = 1;
        }
        7 => {
            a.repeats = 1;
            a.seq_shift = -66_000;
        }
        8..=9 => {
            a.badsum = true;
            a.fake_between = true;
            a.repeats = if index == 8 { 1 } else { 7 };
        }
        10..=11 => {
            a.seqovl_exact = true;
            a.disorder = index == 11;
        }
        12 => a.oob = true,
        13..=18 => {
            a.badsum = true;
            a.repeats = [7, 4, 2][(index - 13) % 3];
            a.seqovl_exact = true;
            a.decoy_hello = true;
            a.ttl = if index >= 16 { 62 } else { 0 };
        }
        19..=32 => {
            a.seqovl = FIXED_SEQOVL_LENGTHS[(index + 4 - FIXED_SEQOVL_FIRST_ARM) / 2] as i32;
            a.decoy_hello = (index - 19) % 2 != 0;
        }
        33..=48 => {
            a.badsum = true;
            a.repeats = [2, 3, 4, 7][(index - 33) % 4];
            a.gap_ms = [0, 20, 80, 300][(index - 33) / 4];
        }
        _ => return None,
    }
    Some(a)
}

/// Дословные порядок и сборка r2o_fallback_plan/fb_arm_at/r2o_arm_plan.
pub const COLD_TLS_BURST_ARM: u8 = 7;

pub fn plan(index: usize, shape: u8, send_cap: usize) -> Option<String> {
    plan_from_arm(&arm(index)?, shape, send_cap)
}

/// Проверенный на реальном роутере generic-кандидат: 64-байтовая
/// непрозрачная вставка перед приветствием + seqovl. Не является частью
/// C-порядка r2o; ставится первым, чтобы не платить полный перебор.
/// Формы: MODERN=1, LEGACY=2, GRANDFATHER=4.
pub fn r2o_pad64_seed(shape: u8, send_cap: usize) -> Option<String> {
    r2o_pad64_seed_with_len(shape, send_cap, 77)
}

/// Несколько длин вставки: измеренный путь выбирает 77/114/172 в
/// зависимости от цели, поэтому ранний перебор должен покрыть их сразу.
pub fn r2o_pad64_seeds(shape: u8, send_cap: usize) -> Vec<String> {
    // 172 чаще всего подтверждался на живом WhatsApp; 77 — следующий по
    // частоте. Остальные длины измеренный путь перебирает сам.
    [172_usize, 77]
        .into_iter()
        .filter_map(|length| r2o_pad64_seed_with_len(shape, send_cap, length))
        .collect()
}

/// Холодная лестница ECH: длины, подтверждённые на живом Discord
/// (`discord.com` 391/114, `gateway.discord.gg` 166, WhatsApp 172/77).
/// Без неё полный классификатор начинал с `seqovl-sni` и не успевал
/// добраться до рабочего pad64-плана на пустом каталоге.
pub fn r2o_ech_pad64_seeds(shape: u8, send_cap: usize) -> Vec<String> {
    [391_usize, 166, 114, 172, 77]
        .into_iter()
        .filter_map(|length| r2o_pad64_seed_with_len(shape, send_cap, length))
        .collect()
}

pub(crate) fn r2o_pad64_seed_with_len(shape: u8, send_cap: usize, length: usize) -> Option<String> {
    if !matches!(shape, 1 | 2 | 4) {
        return None;
    }
    let segment = if send_cap == 0 {
        1400
    } else {
        send_cap.checked_sub(72)?.min(1400)
    };
    if segment == 0 {
        return None;
    }
    Some(format!(
        "r2o-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\n\
         wire detect-tcp-v1\ninput tls-sni\nsegment {segment}\n\
         payload-pad64 2 {length} 15\nseqovl payload=2 poison=0\norder forward\n"
    ))
}

/// Дословный порт `r2o_arm_plan` (`core/compose.c:1552-1751`) для любого
/// набора полей `Poison`, а не только для фиксированного списка плеч.
pub fn plan_from_arm(a: &Poison, shape: u8, send_cap: usize) -> Option<String> {
    let segment = if send_cap == 0 {
        1400
    } else {
        send_cap.checked_sub(72)?.min(1400)
    };
    if segment == 0 {
        return None;
    }
    // C отвергает md5 (его выражает только измеренный/сырой сборщик) и
    // unsigned-поля, которые в Rust представлены i32.
    if a.md5 || a.repeats < 0 || a.gap_ms < 0 || a.seqovl < 0 || a.ttl < 0 {
        return None;
    }
    let header = |version| {
        format!("r2o-plan 1 {version}\nid 00000000000000000000000000000000\nproto tcp tls\n")
    };
    // Кусочная отправка приветствия: статический список разрезов каждые
    // N байт. Точки за концом реального приветствия исполнитель игнорирует.
    if a.chunk != 0 {
        if a.chunk < 2
            || a.chunk > 1400
            || a.badsum
            || a.md5
            || a.repeats != 0
            || a.gap_ms != 0
            || a.disorder
            || a.disorder_pos != 0
            || a.fake_between
            || a.ttl != 0
            || a.autottl
            || a.seq_shift != 0
            || a.decoy_hello
            || a.tcp_ts
            || a.ip_id_zero
            || a.oob
            || a.seqovl != 0
            || a.seqovl_exact
            || a.split_pos != 0
        {
            return None;
        }
        let chunk = a.chunk as usize;
        // Не больше восьми разрезов: девять сегментов достаточно, чтобы
        // разорвать сборку DPI, и это укладывается в язык планов.
        let stride = chunk.max(178);
        let mut text = format!(
            "{}wire detect-tcp-v1\ninput tls-sni\nsegment {segment}\n",
            header(5)
        );
        let mut position = stride;
        while position < 1600 {
            text.push_str(&format!("split payload_start +{position}\n"));
            position = position.saturating_add(stride);
        }
        text.push_str("order forward\n");
        return Some(text);
    }
    if a.disorder_pos != 0 {
        if a.disorder_pos < 0
            || a.disorder_pos as usize > 2048
            || !a.disorder
            || a.seqovl != 0
            || a.seqovl_exact
            || a.badsum
            || a.repeats != 0
            || a.gap_ms != 0
            || a.fake_between
            || a.ttl != 0
            || a.seq_shift != 0
            || a.decoy_hello
            || a.tcp_ts
            || a.ip_id_zero
            || a.oob
        {
            return None;
        }
        return Some(format!(
            "{}wire detect-tcp-v1\ninput tls-sni\nsegment {segment}\nsplit payload_start +{}\norder reverse\n",
            header(5),
            a.disorder_pos
        ));
    }
    if a.oob {
        if a.seqovl != 0
            || a.seqovl_exact
            || a.badsum
            || a.repeats != 0
            || a.gap_ms != 0
            || a.disorder
            || a.fake_between
            || a.ttl != 0
            || a.seq_shift != 0
            || a.decoy_hello
            || a.tcp_ts
            || a.ip_id_zero
        {
            return None;
        }
        return Some(format!(
            "{}wire detect-tcp-v1\ninput tls-sni\nsegment {segment}\noob sni_middle 0f\norder forward\n",
            header(8)
        ));
    }
    let hello = if a.seqovl_exact || a.decoy_hello || a.badsum || a.repeats > 0 || a.fake_between {
        if shape == 1 {
            crate::hello::modern_client_hello("disk.rzd.ru").ok()?
        } else {
            crate::hello::legacy_client_hello("disk.rzd.ru").ok()?
        }
    } else {
        Vec::new()
    };
    let room = send_cap.saturating_sub(120);
    if a.seqovl_exact && room > 0 && hello.len() + 1 > room {
        return None;
    }
    let payload = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut text = header(1);
    let have_fake = a.badsum || a.repeats > 0 || a.fake_between;
    if have_fake {
        let bytes = if a.decoy_hello {
            &hello[..if room > 0 {
                hello.len().min(room)
            } else {
                hello.len()
            }]
        } else {
            &[]
        };
        let value = if a.decoy_hello {
            payload(bytes)
        } else {
            "0f".repeat(if room > 0 { 64.min(room) } else { 64 })
        };
        writeln!(text, "payload 1 {value}").unwrap();
    }
    if a.seqovl_exact {
        writeln!(text, "payload 2 {}", payload(&hello)).unwrap();
    } else if a.seqovl > 0 {
        writeln!(text, "payload 2 {}", "0f".repeat(a.seqovl as usize)).unwrap();
    }
    if have_fake || a.seq_shift != 0 {
        text.push_str("poison 1");
        if a.badsum {
            text.push_str(" badsum");
        }
        // Tcpts/ipidzero — такие же измеренные признаки
        // боевых плеч, как битая сумма; без них план отличается от замера.
        if a.tcp_ts {
            text.push_str(" tcpts");
        }
        if a.ip_id_zero {
            text.push_str(" ipidzero");
        }
        if a.ttl != 0 {
            write!(text, " ttl={}", a.ttl).unwrap();
        }
        if a.seq_shift != 0 {
            text.push_str(" seqshift=-66000");
        }
        text.push('\n');
    }
    if a.seqovl > 0 || a.seqovl_exact || a.disorder || a.fake_between {
        text.push_str("split payload_start +1\n");
    }
    if a.disorder || a.fake_between {
        text.push_str("split sni_middle +0\n");
    }
    if have_fake {
        writeln!(
            text,
            "fake payload=1 poison=1 repeats={} gap_us={} place={}",
            a.repeats.max(1),
            a.gap_ms * 1000,
            if a.fake_between { "between" } else { "before" }
        )
        .unwrap();
    }
    if a.seqovl_exact || a.seqovl > 0 {
        text.push_str("seqovl payload=2 poison=0\n");
    }
    writeln!(
        text,
        "order {}",
        if a.disorder { "reverse" } else { "forward" }
    )
    .unwrap();
    if a.disorder {
        text.push_str("pace 12000\n");
    } else if have_fake {
        text.push_str("pace 15000\n");
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    #[test]
    fn tried_key_matches_first_header_replacement() {
        for text in [
            "",
            "abc",
            "r2o-plan",
            "# ё r2o-plan\nr2o-plan 1 10\n",
            "r2o-plan",
        ] {
            let expected = text
                .replacen("r2o-plan", "r2o-plan", 1)
                .bytes()
                .fold(1_469_598_103_934_665_603_u64, |hash, byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
                });
            assert_eq!(super::tried_key(text), expected);
        }
    }

    #[test]
    fn fnv1a_key_matches_c_full_u64() {
        fn c_fnv1a(text: &str) -> u64 {
            text.bytes()
                .fold(1_469_598_103_934_665_603_u64, |hash, byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
                })
        }
        for text in [
            "r2o-plan 1 11\nid 00112233445566778899aabbccddeeff\n",
            "",
            "r2o-plan 1 6\nsplit sni_middle +0\n",
        ] {
            assert_eq!(super::tried_key(text), c_fnv1a(text), "{text:?}");
        }
    }

    #[test]
    fn fallback_queue_batches_and_tried_hashes_match_donor() {
        let mut output = String::new();
        for shape in [1, 2] {
            let measured = super::plan(12, shape, 1492).unwrap();
            let mut queue = super::FallbackQueue::new(&measured);
            let mut emitted = 0;
            loop {
                let cap = if emitted < 3 {
                    1492
                } else if emitted < 13 {
                    1200
                } else {
                    100
                };
                let Some(text) = queue.next(shape, cap) else {
                    break;
                };
                output.push_str(&format!("{shape} {emitted} {}\n", super::tried_key(&text)));
                output.push_str(&text.replace("r2o-plan", "r2o-plan"));
                emitted += 1;
            }
            assert!(emitted > 0);
            assert!(
                emitted <= super::MAX_FALLBACK_ARMS,
                "the fallback queue must stay bounded"
            );
        }
        if let Ok(path) = std::env::var("R2O_FALLBACK_QUEUE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn arm_plan_arbitrary_combinations_match_donor() {
        use crate::classify::Poison;
        use std::fmt::Write as _;

        fn record(out: &mut String, index: usize, shape: u8, cap: usize, arm: &Poison) {
            let text = super::plan_from_arm(arm, shape, cap);
            writeln!(
                out,
                "case {index} rc={}",
                if text.is_some() { 0 } else { -1 }
            )
            .unwrap();
            if let Some(text) = text {
                out.push_str(&text.replacen("r2o-plan", "r2o-plan", 1));
            }
        }

        let mut out = String::new();

        let mut a = Poison::default();
        a.badsum = true;
        a.repeats = 1;
        a.tcp_ts = true;
        record(&mut out, 0, 1, 1492, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.repeats = 2;
        a.gap_ms = 20;
        a.ip_id_zero = true;
        record(&mut out, 1, 1, 1492, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.ttl = 10;
        a.tcp_ts = true;
        a.ip_id_zero = true;
        record(&mut out, 2, 2, 1492, &a);

        let mut a = Poison::default();
        a.seq_shift = 1;
        a.tcp_ts = true;
        record(&mut out, 3, 1, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        a.disorder_pos = 2;
        record(&mut out, 4, 1, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        a.disorder_pos = 100;
        record(&mut out, 5, 2, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        a.disorder_pos = 2;
        a.seqovl = 4;
        record(&mut out, 6, 1, 1492, &a);

        let mut a = Poison::default();
        a.disorder_pos = 2;
        record(&mut out, 7, 1, 1492, &a);

        let mut a = Poison::default();
        a.oob = true;
        record(&mut out, 8, 1, 1492, &a);

        let mut a = Poison::default();
        a.oob = true;
        a.ttl = 10;
        record(&mut out, 9, 1, 1492, &a);

        let mut a = Poison::default();
        a.md5 = true;
        a.badsum = true;
        record(&mut out, 10, 1, 1492, &a);

        let mut a = Poison::default();
        a.seqovl_exact = true;
        a.badsum = true;
        a.repeats = 1;
        record(&mut out, 11, 1, 1492, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.split_pos = 5;
        a.autottl = true;
        record(&mut out, 12, 1, 1492, &a);

        let mut a = Poison::default();
        a.repeats = 2;
        record(&mut out, 13, 2, 1492, &a);

        let mut a = Poison::default();
        a.fake_between = true;
        a.badsum = true;
        a.repeats = 7;
        a.gap_ms = 300;
        a.tcp_ts = true;
        record(&mut out, 14, 1, 1492, &a);

        let mut a = Poison::default();
        a.seq_shift = 1;
        record(&mut out, 15, 1, 100, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.repeats = 1;
        record(&mut out, 16, 1, 60, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.repeats = 1;
        a.decoy_hello = true;
        a.tcp_ts = true;
        record(&mut out, 17, 2, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        record(&mut out, 18, 1, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        a.disorder_pos = 2048;
        record(&mut out, 19, 1, 1492, &a);

        let mut a = Poison::default();
        a.disorder = true;
        a.disorder_pos = 2049;
        record(&mut out, 20, 1, 1492, &a);

        let mut a = Poison::default();
        a.seqovl = 4;
        a.tcp_ts = true;
        record(&mut out, 21, 1, 1492, &a);

        let mut a = Poison::default();
        a.badsum = true;
        a.repeats = 1;
        a.ttl = 62;
        a.ip_id_zero = true;
        record(&mut out, 22, 1, 1200, &a);

        if let Ok(path) = std::env::var("R2O_ARM_PLAN_DIFF_OUTPUT") {
            std::fs::write(path, &out).unwrap();
        }
        assert!(out.contains("poison 1 badsum tcpts\n"));
        assert!(out.contains("poison 1 badsum ipidzero\n"));
        assert!(out.contains("split payload_start +2048\n"));
        assert!(out.contains("case 10 rc=-1\n"));
        assert!(out.contains("case 20 rc=-1\n"));
    }

    #[test]
    fn own_first_tried_plans_are_skipped_by_later_fallback_queues() {
        let shape = 1;
        let already_tried = super::plan(0, shape, 1492).unwrap();
        let measured = super::plan(12, shape, 1492).unwrap();
        let tried = [super::tried_key(&already_tried)];

        let mut measured_queue = super::FallbackQueue::new_with_tried(&measured, &tried);
        let mut owned_queue = super::FallbackQueue::new_owned_search_with_tried(&tried);
        assert_ne!(
            measured_queue.next(shape, 1492).as_deref(),
            Some(already_tried.as_str())
        );
        assert_ne!(
            owned_queue.next(shape, 1492).as_deref(),
            Some(already_tried.as_str())
        );
    }

    #[test]
    fn measured_failure_fallback_gate_matches_donor() {
        let mut output = String::new();
        for mode in 0..12 {
            let failure = super::MeasuredArmFailure {
                transport: if mode == 1 { 17 } else { 6 },
                search_owned: mode != 2,
                owned_fallback: mode == 3,
                own_first: if mode == 4 { 2 } else { 0 },
                after_cached: mode != 5,
                arm_matches: !matches!(mode, 6 | 7),
                applied: mode != 8,
                local_limit: mode == 9,
                dropped_before: 7,
                dropped_after: if mode == 10 { 8 } else { 7 },
                transport_established: mode != 11,
            };
            let enabled = failure.fallback_enabled();
            assert_eq!(enabled, matches!(mode, 0 | 3), "mode={mode}");
            output.push_str(&format!("{mode} {}\n", u8::from(enabled)));
        }
        if let Ok(path) = std::env::var("R2O_FALLBACK_GATE_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn raw_measurements_do_not_consume_candidate_budget() {
        let mut output = String::new();
        for raw in [0, 5, 67, 100] {
            for candidates in [0, 1, 66, 67] {
                let counts = super::ProbeCounts { raw, candidates };
                let remaining = counts.remaining(67);
                assert_eq!(
                    remaining,
                    67 - candidates,
                    "raw={raw}, candidates={candidates}"
                );
                output.push_str(&format!("{raw} {candidates} {remaining}\n"));
            }
        }
        if let Ok(path) = std::env::var("R2O_RAW_BUDGET_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn fallback_plans_match_donor() {
        assert!(
            super::plan(0, 1, 1492).is_some(),
            "donor's first fallback arm is missing"
        );
        let mut output = String::new();
        for shape in [1, 2] {
            for cap in [0, 1492, 1200, 100, 60] {
                for index in 0..=49 {
                    let plan = super::plan(index, shape, cap);
                    output.push_str(&format!(
                        "{shape} {cap} {index} {}\n",
                        if plan.is_some() { "plan" } else { "skip" }
                    ));
                    if let Some(text) = plan {
                        let records = crate::plan_text::compile_text(&text).unwrap();
                        r2o_core::plan::Plan::parse(&records).unwrap();
                        output.push_str(&text.replace("r2o-plan", "r2o-plan"));
                    }
                }
            }
        }
        if let Ok(path) = std::env::var("R2O_FALLBACK_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn opaque_owned_search_starts_with_donor_fallback_queue() {
        let mut queue = super::FallbackQueue::new_owned_search();
        let mut output = String::new();
        for _ in 0..8 {
            let text = queue
                .next(1, 1492)
                .expect("donor fallback batch has eight arms");
            output.push_str(&text.replace("r2o-plan", "r2o-plan"));
        }
        if let Ok(path) = std::env::var("R2O_OWNED_FALLBACK_DIFF_OUTPUT") {
            std::fs::write(path, output).unwrap();
        }
    }

    #[test]
    fn owned_fallback_queue_is_bounded() {
        let mut queue = super::FallbackQueue::new_owned_search();
        let mut count = 0;
        while queue.next(1, 1492).is_some() {
            count += 1;
        }
        assert!(count >= 8, "the fast batch must stay available");
        assert!(
            count <= super::MAX_FALLBACK_ARMS,
            "the old 49-arm ladder must not return"
        );
    }

    #[test]
    fn fallback_queue_is_compact_lazy_and_returns_one_candidate_per_request() {
        let shape = 1;
        let send_cap = 1492;
        let measured = super::plan(12, shape, send_cap).unwrap();
        let mut queue = super::FallbackQueue::new(&measured);
        // Компактная фиксированная очередь без Vec/VecDeque в состоянии.
        assert!(std::mem::size_of::<super::FallbackQueue>() <= 1536);
        assert!(std::mem::size_of::<super::FallbackQueue>() >= 1024);
        let (arm, text) = queue.next_candidate(shape, send_cap).unwrap();
        assert_eq!(usize::from(arm), 0);
        assert_eq!(text, super::plan(0, shape, send_cap).unwrap());
        // Следующий вызов продолжает с другого дескриптора, а не с копии
        // заранее сгенерированной пачки.
        let (next_arm, next_text) = queue.next_candidate(shape, send_cap).unwrap();
        assert_ne!(next_arm, arm);
        assert_ne!(next_text, text);
        // Тот же запрос с другим send_cap генерирует один кандидат заново.
        let mut sized = super::FallbackQueue::new(&measured);
        let small = sized.next(shape, 100);
        assert_ne!(small, sized.next(shape, 1492));
        // 53 дескриптора остаются доступны, суммарно не больше предела.
        let mut all = super::FallbackQueue::new_owned_search();
        let mut count = 0;
        while all.next(shape, send_cap).is_some() {
            count += 1;
            assert!(count <= super::MAX_FALLBACK_ARMS);
        }
        assert!(count >= super::FAST_FALLBACK_ARMS);
    }

    #[test]
    fn pad64_seed_compiles_for_tls_shapes_only() {
        for shape in [1, 2, 4] {
            let text = super::r2o_pad64_seed(shape, 1492).expect("tls seed");
            let bytes = crate::plan_text::compile_text(&text).expect("compile");
            r2o_core::plan::Plan::parse(&bytes).expect("parse");
            assert!(text.contains("payload-pad64 2 77 15"));
        }
        assert!(super::r2o_pad64_seed(3, 1492).is_none(), "QUIC не TLS");
    }
}
