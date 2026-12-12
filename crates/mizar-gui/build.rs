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
    let assets_dir = manifest_dir.join("..").join("..").join("assets");
    let ico_app = assets_dir.join("mizar.ico");
    let ico_mzf = assets_dir.join("mizar-mzf.ico");
    let ico_mzb = assets_dir.join("mizar-mzb.ico");
    let ico_mzx = assets_dir.join("mizar-mzx.ico");

    for p in [&ico_app, &ico_mzf, &ico_mzb, &ico_mzx] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    if !ico_app.exists() {
        return;
    }

    let esc = |p: &PathBuf| -> String {
        let abs = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let s = abs.to_string_lossy().replace('\\', "/");
        s.strip_prefix("//?/").unwrap_or(&s).to_string()
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("mizar_gui_resources.rc");
    // Resource IDs 1..=4 map cleanly to Explorer icon indices 0..=3 inside mizar-gui.exe!
    let rc_content = format!(
        r#"1 ICON "{}"
2 ICON "{}"
3 ICON "{}"
4 ICON "{}"

1 VERSIONINFO
FILEVERSION 0,1,0,0
PRODUCTVERSION 0,1,0,0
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
            VALUE "FileDescription", "Mizar Archive Manager"
            VALUE "FileVersion", "0.1.0.0"
            VALUE "InternalName", "mizar-gui"
            VALUE "OriginalFilename", "mizar-gui.exe"
            VALUE "ProductName", "Mizar"
            VALUE "ProductVersion", "0.1.0.0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#,
        esc(&ico_app),
        esc(&ico_mzf),
        esc(&ico_mzb),
        esc(&ico_mzx),
    );
    fs::write(&rc_path, rc_content).expect("write mizar_gui_resources.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_dir.join("mizar_gui_resources.o");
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
            .expect("failed to invoke windres to embed Windows icons");
        assert!(status.success(), "windres failed with status {status}");
        println!("cargo:rustc-link-arg-bin=mizar-gui={}", obj_path.display());
    } else if target_env == "msvc" {
        let res_path = out_dir.join("mizar_gui_resources.res");
        let status = Command::new("rc.exe")
            .args([
                "/nologo",
                "/fo",
                res_path.to_str().unwrap(),
                rc_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke rc.exe to embed Windows icons");
        assert!(status.success(), "rc.exe failed with status {status}");
        println!("cargo:rustc-link-arg-bin=mizar-gui={}", res_path.display());
    }
}
