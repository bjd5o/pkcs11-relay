// Compile the Swift shim into a static library and link it. The Swift runtime and the system
// frameworks (CryptoKit, Security, Foundation) come in through the object files' autolink entries,
// so only their search paths are given here.
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let lib = out.join("libEnclaveShim.a");
    let st = Command::new("xcrun")
        .args([
            "swiftc",
            "-parse-as-library",
            "-emit-library",
            "-static",
            "-O",
        ])
        .args([
            "-module-name",
            "EnclaveShim",
            "-target",
            "arm64-apple-macos26.0",
        ])
        .arg("swift/EnclaveShim.swift")
        .arg("-o")
        .arg(&lib)
        .status()
        .expect("running swiftc");
    assert!(st.success(), "swiftc failed");
    println!("cargo:rerun-if-changed=swift/EnclaveShim.swift");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=EnclaveShim");
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    let sdk = String::from_utf8(
        Command::new("xcrun")
            .args(["--show-sdk-path"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    println!(
        "cargo:rustc-link-search=native={}/usr/lib/swift",
        sdk.trim()
    );
}
