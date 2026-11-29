//! Feeds arbitrary bytes to the Vorbis comment parser through its harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::vorbis_comment::run(data);
});
