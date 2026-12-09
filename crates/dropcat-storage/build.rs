fn main() {
    // `bundled-sqlcipher` links a provided OpenSSL (`libcrypto`). On Windows the
    // static OpenSSL build needs these system libraries; the default vendored
    // build pulls them in through openssl-sys instead.
    if std::env::var_os("CARGO_FEATURE_PREBUILT_SQLCIPHER_OPENSSL").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
    {
        for lib in [
            "ws2_32", "gdi32", "crypt32", "user32", "advapi32", "bcrypt",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
}
