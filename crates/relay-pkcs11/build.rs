//! On Apple targets, compile the Secure Enclave shim (`swift/RelayEnclave.swift`) into a static
//! library and link it (docs/pqc-plan.md, "The provider's client key"). Other targets build
//! nothing here: the provider keeps its file key there.
//!
//! The Swift runtime and the system frameworks (CryptoKit, Security, Foundation) come in through
//! the object file's autolink entries, so only their search paths are given. Deployment target
//! 26 everywhere: Enclave ML-DSA-87 needs macOS and iPadOS 26.

use std::path::PathBuf;
use std::process::Command;

const SHIM: &str = "swift/RelayEnclave.swift";
const MIN_OS: &str = "26.0";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={SHIM}");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os != "macos" && os != "ios" {
        return;
    }
    let target = std::env::var("TARGET").expect("TARGET");
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("no Swift target for architecture {other:?}"),
    };
    let simulator = target.ends_with("-sim") || (os == "ios" && arch == "x86_64");
    let (swift_target, sdk) = match (os.as_str(), simulator) {
        ("macos", _) => (format!("{arch}-apple-macos{MIN_OS}"), "macosx"),
        ("ios", false) => (format!("{arch}-apple-ios{MIN_OS}"), "iphoneos"),
        _ => (
            format!("{arch}-apple-ios{MIN_OS}-simulator"),
            "iphonesimulator",
        ),
    };
    let sdk_path = xcrun(&["--sdk", sdk, "--show-sdk-path"]);

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let lib = out.join("libRelayEnclave.a");
    let st = Command::new("xcrun")
        .args(["--sdk", sdk, "swiftc"])
        .args(["-parse-as-library", "-emit-library", "-static", "-O"])
        .args(["-module-name", "RelayEnclave", "-target", &swift_target])
        .args(["-sdk", &sdk_path])
        .arg(SHIM)
        .arg("-o")
        .arg(&lib)
        .status()
        .expect("running xcrun swiftc (Xcode's command line tools are needed on Apple targets)");
    assert!(st.success(), "swiftc failed on {SHIM}");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=RelayEnclave");
    println!("cargo:rustc-link-search=native={sdk_path}/usr/lib/swift");
    if os == "macos" {
        println!("cargo:rustc-link-search=native=/usr/lib/swift");
    }
}

fn xcrun(args: &[&str]) -> String {
    let o = Command::new("xcrun")
        .args(args)
        .output()
        .expect("running xcrun");
    assert!(o.status.success(), "xcrun {args:?} failed");
    String::from_utf8(o.stdout)
        .expect("xcrun output")
        .trim()
        .to_string()
}
