use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon_64.rgba");
    println!("cargo:rerun-if-changed=assets/logo.png");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rc_path = manifest_dir.join("assets").join("app.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_obj = out_dir.join("app_rc.o");

    let windres_candidates = [
        r"C:\Users\Public\llvm-mingw-ucrt\bin\x86_64-w64-mingw32-windres.exe",
        "x86_64-w64-mingw32-windres",
        "windres",
    ];

    for candidate in windres_candidates {
        if candidate.contains('\\') && !Path::new(candidate).exists() {
            continue;
        }
        let status = Command::new(candidate)
            .arg(&rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&res_obj)
            .status();
        if let Ok(st) = status {
            if st.success() {
                println!("cargo:rustc-link-arg={}", res_obj.display());
                return;
            }
        }
    }

    println!("cargo:warning=windres not found; Windows PE icon resource was not embedded.");
}
