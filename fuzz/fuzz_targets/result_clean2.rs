#![no_main]
libfuzzer_sys::fuzz_target!(|d: &[u8]| burnervm::fuzzcheck::guest::result_clean2(d));
