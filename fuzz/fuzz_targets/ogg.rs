//! Feeds arbitrary bytes to the Ogg page and packet parser through its
//! harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::ogg::run(data);
});
