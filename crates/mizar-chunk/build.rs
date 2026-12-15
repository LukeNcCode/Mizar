use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_ml64_windows() -> Option<PathBuf> {
    // 1. Already on PATH (e.g. MSVC developer prompt / GitHub Actions msvc-dev-cmd)
    if Command::new("ml64").arg("/?").output().is_ok() {
        return Some(PathBuf::from("ml64"));
    }

    // 2. Discover via Visual Studio vswhere.exe (works even when building with x86_64-pc-windows-gnu!)
    let vswhere = PathBuf::from(
        env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string()),
    )
    .join("Microsoft Visual Studio")
    .join("Installer")
    .join("vswhere.exe");

    if vswhere.exists() {
        if let Ok(out) = Command::new(&vswhere)
            .args(["-latest", "-products", "*", "-property", "installationPath"])
            .output()
        {
            if out.status.success() {
                let install = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !install.is_empty() {
                    let msvc_root = PathBuf::from(install).join("VC").join("Tools").join("MSVC");
                    if let Ok(entries) = std::fs::read_dir(&msvc_root) {
                        let mut versions: Vec<PathBuf> = entries
                            .filter_map(|e| e.ok().map(|x| x.path()))
                            .filter(|p| p.is_dir())
                            .collect();
                        versions.sort();
                        for ver in versions.into_iter().rev() {
                            let cand = ver.join("bin").join("Hostx64").join("x64").join("ml64.exe");
                            if cand.exists() {
                                return Some(cand);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn try_assemble_x64_asm(asm_dir: &Path, out_dir: &Path, target_os: &str, _target_env: &str) -> Option<Vec<PathBuf>> {
    let asm_files = ["LzFindOpt.asm", "LzmaDecOpt.asm"];

    // 1. Windows x86-64 (BOTH MSVC and MinGW-w64 GNU!): Microsoft Macro Assembler (`ml64.exe`)
    // emits standard PE/COFF x64 `.obj` files with zero CRT imports, linkable by both link.exe and GNU ld!
    if cfg!(windows) && target_os == "windows" {
        if let Some(ml64) = find_ml64_windows() {
            let mut objs = Vec::new();
            let mut all_ok = true;
            for name in asm_files {
                let src = asm_dir.join(name);
                let obj = out_dir.join(name.replace(".asm", ".obj"));
                let status = Command::new(&ml64)
                    .args(["/nologo", "/c", "/Cx", "/Dx64=1"])
                    .arg(format!("/I{}", asm_dir.display()))
                    .arg(format!("/Fo{}", obj.display()))
                    .arg(&src)
                    .status();
                match status {
                    Ok(s) if s.success() && obj.exists() => objs.push(obj),
                    _ => {
                        all_ok = false;
                        break;
                    }
                }
            }
            if all_ok && objs.len() == asm_files.len() {
                return Some(objs);
            }
        }
    }

    // 2. UASM / ASMC (cleanly supports 7-Zip's MASM x64 syntax on Windows GNU & Linux x64)
    let is_windows = target_os == "windows";
    let is_linux = target_os == "linux";
    if !is_windows && !is_linux {
        return None;
    }

    for tool in ["uasm", "uasm64", "asmc"] {
        let mut objs = Vec::new();
        let mut all_ok = true;
        for name in asm_files {
            let src = asm_dir.join(name);
            let ext = if is_windows { ".obj" } else { ".o" };
            let obj = out_dir.join(name.replace(".asm", ext));
            let mut cmd = Command::new(tool);
            cmd.arg("-nologo");
            if is_windows {
                cmd.arg("-win64");
            } else {
                cmd.args(["-elf64", "-DABI_LINUX"]);
            }
            cmd.arg(format!("-I{}", asm_dir.display()));
            cmd.arg(format!("-Fo{}", obj.display()));
            cmd.arg(&src);
            match cmd.status() {
                Ok(s) if s.success() && obj.exists() => objs.push(obj),
                _ => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok && objs.len() == asm_files.len() {
            return Some(objs);
        }
    }

    None
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let vendor_dir = manifest_dir.join("vendor");
    let sdk_dir = vendor_dir.join("lzma-sdk");
    let asm_dir = sdk_dir.join("asm");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", vendor_dir.join("mizar_lzma_bridge.c").display());
    println!("cargo:rerun-if-changed={}", sdk_dir.display());
    println!("cargo:rerun-if-changed={}", asm_dir.display());
    if let Ok(entries) = std::fs::read_dir(&asm_dir) {
        for ent in entries.flatten() {
            println!("cargo:rerun-if-changed={}", ent.path().display());
        }
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let asm_objs = if target_arch == "x86_64" {
        try_assemble_x64_asm(&asm_dir, &out_dir, &target_os, &target_env)
    } else {
        None
    };
    println!("cargo::rustc-check-cfg=cfg(mizar_7z_asm)");
    let use_asm = asm_objs.is_some();
    if use_asm {
        println!("cargo:rustc-cfg=mizar_7z_asm");
    }

    let mut build = cc::Build::new();
    build
        .include(&sdk_dir)
        .warnings(false)
        .define("NDEBUG", None);

    if target_os != "windows" {
        build.define("_REENTRANT", None);
        build.define("_FILE_OFFSET_BITS", "64");
        build.define("_LARGEFILE_SOURCE", None);
    }

    if use_asm {
        build.define("Z7_LZMA_DEC_OPT", None);
    }

    if target_env == "msvc" {
        build.flag("/O2");
    } else {
        build.flag("-O3");
        build.flag("-fomit-frame-pointer");
    }

    let mut c_files: Vec<&str> = vec![
        "7zCrc.c",
        "7zCrcOpt.c",
        "7zStream.c",
        "Alloc.c",
        "Bra.c",
        "Bra86.c",
        "BraIA64.c",
        "CpuArch.c",
        "Delta.c",
        "LzFind.c",
        "LzFindMt.c",
        "Lzma2Dec.c",
        "Lzma2Enc.c",
        "LzmaDec.c",
        "LzmaEnc.c",
        "MtCoder.c",
        "MtDec.c",
        "Sha256.c",
        "Sha256Opt.c",
        "Threads.c",
        "Xz.c",
        "XzCrc64.c",
        "XzCrc64Opt.c",
        "XzDec.c",
        "XzEnc.c",
        "XzIn.c",
    ];
    if !use_asm {
        // Portable C GetMatchesSpecN_2 when ASM LzFindOpt.asm is not assembled
        c_files.push("LzFindOpt.c");
    }

    for f in c_files {
        build.file(sdk_dir.join(f));
    }
    build.file(vendor_dir.join("mizar_lzma_bridge.c"));

    if let Some(objs) = asm_objs {
        for obj in objs {
            build.object(obj);
        }
    }

    build.compile("mizar_7z_kernel");

    if target_os != "windows" && target_env != "musl" {
        println!("cargo:rustc-link-lib=pthread");
    }
}
