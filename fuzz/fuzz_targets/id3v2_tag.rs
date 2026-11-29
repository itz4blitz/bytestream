//! Feeds arbitrary bytes to the ID3v2 parser through its harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::id3v2_tag::run(data);
});
