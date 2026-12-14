use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let assets_dir = manifest_dir.join("..").join("..").join("assets");
    let ico_app = assets_dir.join("mizar.ico");
    let png_app_128 = assets_dir.join("mizar-icon-128.png");
    let ico_mzf = assets_dir.join("mizar-mzf.ico");
    let ico_mzb = assets_dir.join("mizar-mzb.ico");
    let ico_mzx = assets_dir.join("mizar-mzx.ico");

    for p in [&ico_app, &png_app_128, &ico_mzf, &ico_mzb, &ico_mzx] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=tauri.conf.json");

    let mut windows = tauri_build::WindowsAttributes::new();
    if ico_app.exists() {
        windows = windows.window_icon_path(&ico_app);
    }

    // Embed our 3 distinct per-tier archive icons (.mzf / .mzb / .mzx) directly after Tauri's
    // main app icon (resource ID 32512) so Explorer icon indices 0..=3 inside mizar-gui.exe stay intact!
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" && ico_mzf.exists() && ico_mzb.exists() && ico_mzx.exists() {
        let esc = |p: &PathBuf| -> String {
            let abs = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            let s = abs.to_string_lossy().replace('\\', "/");
            s.strip_prefix("//?/").unwrap_or(&s).to_string()
        };
        let extra_rc = format!(
            "32513 ICON \"{}\"\n32514 ICON \"{}\"\n32515 ICON \"{}\"\n",
            esc(&ico_mzf),
            esc(&ico_mzb),
            esc(&ico_mzx),
        );
        windows = windows.append_rc_content(extra_rc);
    }

    let attrs = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
