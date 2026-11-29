//! Feeds arbitrary bytes to the `WebAuthn` authenticator-data parser through its harness.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bytestream_fuzz::webauthn_authdata::run(data);
});
