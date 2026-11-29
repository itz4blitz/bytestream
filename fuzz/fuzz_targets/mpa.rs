//! Feeds arbitrary bytes to the MPEG audio parsers through their harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::mpa::run(data);
});
