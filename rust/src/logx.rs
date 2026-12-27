//! Minimal stderr logging in the same shape as the Python build's `logging.basicConfig` line.

use crate::timeutil::now_millis;

fn stamp() -> String {
    let iso = crate::timeutil::iso_from_millis(now_millis());
    // 2026-12-27T11:00:00.123+00:00 -> 2026-12-27 11:00:00,123
    format!("{} {},{}", &iso[..10], &iso[11..19], &iso[20..23])
}

pub fn emit(level: &str, target: &str, msg: &str) {
    eprintln!("{} {level} {target}: {msg}", stamp());
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::logx::emit("INFO", "noncegate", &format!($($arg)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::logx::emit("WARNING", "noncegate", &format!($($arg)*)) };
}
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::logx::emit("ERROR", "noncegate", &format!($($arg)*)) };
}
