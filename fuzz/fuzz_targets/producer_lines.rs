#![no_main]
libfuzzer_sys::fuzz_target!(|d: &[u8]| burnervm::fuzzcheck::host::producer_lines(d));
