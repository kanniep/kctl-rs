#![no_main]
use libfuzzer_sys::fuzz_target;
use kctl_tui::app::{ViewKind, parse_layout};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        for v in [ViewKind::Cai, ViewKind::Run, ViewKind::Sql, ViewKind::Redis, ViewKind::AlloyDb] {
            let _ = parse_layout(s, v);
        }
    }
});
