//! Feeds arbitrary bytes to the `WebAuthn` attestation-object parser through its harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::webauthn_attestation::run(data);
});
