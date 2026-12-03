use std::{fs, path::Path};

pub struct ProcStat {
    pub state: u8,
    pub start_ticks: u64,
    pub cpu_ticks: Option<u64>,
}

impl ProcStat {
    pub fn read(base: &Path) -> Option<Self> {
        Self::parse(&fs::read_to_string(base.join("stat")).ok()?).map(|(_, stat)| stat)
    }

    pub fn parse(stat: &str) -> Option<(&str, Self)> {
        // Поле comm может содержать пробелы и закрывающую скобку.
        let (_, stat) = stat.split_once('(')?;
        let (name, stat) = stat.rsplit_once(')')?;
        let mut fields = stat.split_ascii_whitespace();
        let state = *fields.next()?.as_bytes().first()?;
        let user = fields.nth(10)?.parse::<u64>().ok();
        let system = fields.next()?.parse::<u64>().ok();
        Some((
            name,
            Self {
                state,
                start_ticks: fields.nth(6)?.parse().ok()?,
                cpu_ticks: user
                    .zip(system)
                    .and_then(|(user, system)| user.checked_add(system)),
            },
        ))
    }
}

pub fn proc_field(line: &str, key: &str) -> Option<i64> {
    let (field, rest) = line.split_once(':')?;
    if field != key.trim_end_matches(':') {
        return None;
    }
    let value = rest.split_whitespace().next()?.parse::<i64>().ok()?;
    (value >= 0).then_some(value)
}

pub fn status_number(status: &str, key: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| proc_field(line, key))
        .and_then(|value| u64::try_from(value).ok())
}
