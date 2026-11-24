#![no_main]
libfuzzer_sys::fuzz_target!(|d: &[u8]| burnervm::fuzzcheck::host::result_clean(d));
