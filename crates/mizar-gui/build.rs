use std::env;
use std::fs;
use std::path::PathBuf;

const APP_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">
      <longPathAware>true</longPathAware>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let assets_dir = manifest_dir.join("..").join("..").join("assets");
    let ico_app = assets_dir.join("mizar.ico");
    let png_app_128 = assets_dir.join("mizar-icon-128.png");

    for p in [&ico_app, &png_app_128] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed={}", assets_dir.join("icons").display());

    let mut windows = tauri_build::WindowsAttributes::new().app_manifest(APP_MANIFEST);
    if ico_app.exists() {
        windows = windows.window_icon_path(&ico_app);
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    // On MinGW-w64 (`windows-gnu`), GCC's default specs auto-link `default-manifest.o` via
    // `%:if-exists(default-manifest.o%s)`. Some MinGW distributions (e.g. WinLibs) ship a customized
    // `default-manifest.o` that collides with Tauri's embedded manifest in GNU ld (`.rsrc merge
    // failure: multiple non-default manifests`). Placing a valid 20-byte empty COFF object named
    // `default-manifest.o` in OUT_DIR cleanly shadows it so only our unified APP_MANIFEST is linked.
    if target_os == "windows" && target_env == "gnu" {
        if let Ok(out_dir) = env::var("OUT_DIR") {
            let machine: [u8; 2] = match target_arch.as_str() {
                "x86_64" => [0x64, 0x86],  // IMAGE_FILE_MACHINE_AMD64
                "x86" => [0x4c, 0x01],     // IMAGE_FILE_MACHINE_I386
                "aarch64" => [0x64, 0xaa], // IMAGE_FILE_MACHINE_ARM64
                _ => [0x64, 0x86],
            };
            let mut empty_coff = [0u8; 20];
            empty_coff[0] = machine[0];
            empty_coff[1] = machine[1];
            let stub_path = PathBuf::from(&out_dir).join("default-manifest.o");
            if fs::write(&stub_path, empty_coff).is_ok() {
                // GCC resolves `%s` specs (`default-manifest.o%s`) via `-B` search prefixes first.
                println!("cargo:rustc-link-arg=-B{out_dir}");
            }
        }
    }

    let attrs = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
