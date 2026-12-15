use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_app = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("icons")
        .join("icon.ico");
    println!("cargo:rerun-if-changed={}", ico_app.display());
    if !ico_app.exists() {
        return;
    }

    let abs = fs::canonicalize(&ico_app).unwrap_or(ico_app);
    let s = abs.to_string_lossy().replace('\\', "/");
    let ico_path = s.strip_prefix("//?/").unwrap_or(&s);

    let ver_major = env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_else(|_| "0".into());
    let ver_minor = env::var("CARGO_PKG_VERSION_MINOR").unwrap_or_else(|_| "0".into());
    let ver_patch = env::var("CARGO_PKG_VERSION_PATCH").unwrap_or_else(|_| "0".into());
    let ver_comma = format!("{ver_major},{ver_minor},{ver_patch},0");
    let ver_dot = format!("{ver_major}.{ver_minor}.{ver_patch}.0");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("mizar_cli_resources.rc");
    let rc_content = format!(
        r#"1 ICON "{ico_path}"

1 VERSIONINFO
FILEVERSION {ver_comma}
PRODUCTVERSION {ver_comma}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "Mizar Open Source"
            VALUE "FileDescription", "Mizar Archive CLI"
            VALUE "FileVersion", "{ver_dot}"
            VALUE "InternalName", "mizar"
            VALUE "OriginalFilename", "mizar.exe"
            VALUE "ProductName", "Mizar"
            VALUE "ProductVersion", "{ver_dot}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );
    fs::write(&rc_path, rc_content).expect("write mizar_cli_resources.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_dir.join("mizar_cli_resources.o");
        let status = Command::new("windres")
            .args([
                "-O",
                "coff",
                "-i",
                rc_path.to_str().unwrap(),
                "-o",
                obj_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke windres to embed Windows icon");
        assert!(status.success(), "windres failed with status {status}");
        println!("cargo:rustc-link-arg-bin=mizar={}", obj_path.display());
    } else if target_env == "msvc" {
        let res_path = out_dir.join("mizar_cli_resources.res");
        let status = Command::new("rc.exe")
            .args([
                "/nologo",
                "/fo",
                res_path.to_str().unwrap(),
                rc_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke rc.exe to embed Windows icon");
        assert!(status.success(), "rc.exe failed with status {status}");
        println!("cargo:rustc-link-arg-bin=mizar={}", res_path.display());
    }
}
