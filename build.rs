use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn try_run_rc(program: &Path, rc_path: &Path, res_out: &Path) -> bool {
    let status = Command::new(program)
        .arg("/nologo")
        .arg(format!("/fo{}", res_out.display()))
        .arg(rc_path)
        .status();
    matches!(status, Ok(st) if st.success()) && res_out.is_file()
}

fn try_run_llvm_rc(program: &str, rc_path: &Path, res_out: &Path) -> bool {
    let status = Command::new(program)
        .arg("/FO")
        .arg(res_out)
        .arg(rc_path)
        .status();
    matches!(status, Ok(st) if st.success()) && res_out.is_file()
}

fn find_windows_kit_rc() -> Option<PathBuf> {
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits_root).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        let rc = ver.join("x64").join("rc.exe");
        if rc.is_file() {
            return Some(rc);
        }
    }
    None
}

fn try_run_windres(program: &str, rc_path: &Path, res_obj: &Path) -> bool {
    let status = Command::new(program)
        .arg(rc_path)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(res_obj)
        .status();
    matches!(status, Ok(st) if st.success()) && res_obj.is_file()
}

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
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rc_path = manifest_dir.join("assets").join("app.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    if target_env == "msvc" {
        let res_out = out_dir.join("app_rc.res");
        if try_run_rc(Path::new("rc.exe"), &rc_path, &res_out) {
            println!("cargo:rustc-link-arg={}", res_out.display());
            return;
        }
        if let Some(kit_rc) = find_windows_kit_rc() {
            if try_run_rc(&kit_rc, &rc_path, &res_out) {
                println!("cargo:rustc-link-arg={}", res_out.display());
                return;
            }
        }
        if try_run_llvm_rc("llvm-rc", &rc_path, &res_out) {
            println!("cargo:rustc-link-arg={}", res_out.display());
            return;
        }
        println!("cargo:warning=rc.exe/llvm-rc not found; Windows PE icon resource was not embedded.");
        return;
    }

    let res_obj = out_dir.join("app_rc.o");
    let mut windres_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(w) = env::var("WINDRES") {
        let trimmed = w.trim();
        if !trimmed.is_empty() {
            windres_candidates.push(PathBuf::from(trimmed));
        }
    }
    for env_key in [
        "CC_x86_64_pc_windows_gnullvm",
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER",
    ] {
        if let Ok(val) = env::var(env_key) {
            if let Some(parent) = Path::new(val.trim()).parent() {
                for name in ["x86_64-w64-mingw32-windres.exe", "windres.exe", "llvm-windres.exe"] {
                    let sib = parent.join(name);
                    if sib.is_file() {
                        windres_candidates.push(sib);
                    }
                }
            }
        }
    }
    windres_candidates.push(PathBuf::from("x86_64-w64-mingw32-windres"));
    windres_candidates.push(PathBuf::from("windres"));

    for candidate in windres_candidates {
        if try_run_windres(&candidate.to_string_lossy(), &rc_path, &res_obj) {
            println!("cargo:rustc-link-arg={}", res_obj.display());
            return;
        }
    }

    println!("cargo:warning=windres not found on PATH; Windows PE icon resource was not embedded.");
}
