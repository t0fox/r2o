//! C `sched_say` (`core/r2oc.c:150-157`): журнал планировщика печатается в
//! stdout с локальным временем `ЧЧ:ММ:СС` и немедленным `fflush`, чтобы
//! строка была видна сразу при перенаправлении в файл.
//!
//! C `r2o_sched_set_say(s, sched_say, NULL)` направляет в эту функцию и
//! `say_quiet` (`core/sched.c:1615-1632`), поэтому подтверждённые строки
//! планировщика в r2oc имеют тот же префикс времени.

#[cfg(unix)]
pub fn r2o_sched_say_at(epoch_seconds: i64, line: &str) -> String {
    let moment = epoch_seconds as _;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let converted = unsafe { libc::localtime_r(&moment, &mut tm) };
    if converted.is_null() {
        // C оставил бы tm неинициализированным (UB); детерминированный
        // ноль лучше повторения неопределённого поведения.
        return format!("00:00:00 {line}");
    }
    format!("{:02}:{:02}:{:02} {line}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

#[cfg(unix)]
pub fn r2o_sched_say(line: &str) {
    use std::io::Write as _;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    println!("{}", r2o_sched_say_at(now, line));
    let _ = std::io::stdout().flush();
}
