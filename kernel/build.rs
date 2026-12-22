// Hands the arch-appropriate linker script to rust-lld. Only the kernel binary is linked with it.
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH");
    let script = match arch.as_str() {
        "aarch64" => "linker.ld",
        "x86_64" if std::env::var_os("CARGO_FEATURE_LIMINE").is_some() => {
            "linker-x86_64-limine.ld"
        }
        "x86_64" => "linker-x86_64.ld",
        other => panic!("unsupported target architecture: {other}"),
    };
    println!("cargo:rustc-link-arg-bins=-T{dir}/{script}");
    println!("cargo:rustc-link-arg-bins=--no-dynamic-linker");
    if arch == "x86_64" {
        // Ensure a static, non-PIE ET_EXEC layout matching the fixed higher-half linker script.
        println!("cargo:rustc-link-arg-bins=--no-pie");
    }
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rerun-if-changed=build.rs");
}
