#![no_main]
libfuzzer_sys::fuzz_target!(|d: &[u8]| burnervm::fuzzcheck::guest::guest_report(d));
