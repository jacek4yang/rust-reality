#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::str::from_utf8(input) {
        use rust_reality::runtime::machine::fuzz_send_queue_limits as supports;
        let (core, tcp) = text.split_once('\n').unwrap_or((text, ""));
        if supports(core, tcp) {
            let limits: Vec<u32> = tcp
                .split_ascii_whitespace()
                .map(|v| v.parse().unwrap())
                .collect();
            assert_eq!(limits.len(), 3);
            assert_eq!(limits[2], 4 * 1024 * 1024);
            assert!(limits[0] > 0 && limits.is_sorted());
            assert!(core.trim().parse::<u32>().unwrap() >= limits[2]);
        }
        assert_eq!(
            supports(core, "4096 16384 4194304"),
            core.trim().parse::<u32>().is_ok_and(|v| v >= 4194304)
        );
    }
});
