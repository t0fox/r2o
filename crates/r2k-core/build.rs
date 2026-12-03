fn main() {
    // option_env! не отслеживается Cargo: release ID должен попадать в
    // control-протокол даже при инкрементальной пересборке.
    println!("cargo:rerun-if-env-changed=R2O_RELEASE_ID");
    println!("cargo:rerun-if-env-changed=R2O_COMMIT");
    println!("cargo:rerun-if-env-changed=R2O_RELEASE_TITLE");
    println!("cargo:rerun-if-env-changed=R2O_BUILD_TOOLCHAIN");
    println!("cargo:rerun-if-env-changed=R2O_BUILD_ALLOCATOR");
    println!(
        "cargo:rustc-env=R2O_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    println!(
        "cargo:rustc-env=R2O_BUILD_PROFILE={}",
        std::env::var("PROFILE").unwrap()
    );
    let rustc = std::process::Command::new(std::env::var_os("RUSTC").unwrap())
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_default();
    if !rustc.is_empty() {
        println!("cargo:rustc-env=R2O_BUILD_RUSTC={rustc}");
    }
    let mut identity = b"\0R2O:BUILD:1\0".to_vec();
    for (name, value) in [
        ("release", std::env::var("R2O_RELEASE_ID").ok()),
        ("version", std::env::var("R2O_RELEASE_TITLE").ok()),
        ("git_sha", std::env::var("R2O_COMMIT").ok()),
        ("target", std::env::var("TARGET").ok()),
        ("rustc", Some(rustc)),
        ("toolchain", std::env::var("R2O_BUILD_TOOLCHAIN").ok()),
        ("allocator", std::env::var("R2O_BUILD_ALLOCATOR").ok()),
        ("profile", std::env::var("PROFILE").ok()),
    ] {
        if let Some(value) = value.filter(|v| v.len() <= 256 && !v.chars().any(char::is_control)) {
            identity.extend_from_slice(format!("{name}={value}\n").as_bytes());
        }
    }
    identity.extend_from_slice(b"\0R2O:END:1\0");
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(output.join("build-identity"), identity).unwrap();
}
