use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(has_npcap_sdk)");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(env_dir) = env::var("NPCAP_SDK_DIR") {
            candidates.push(PathBuf::from(env_dir).join("Lib").join("x64"));
        }
        candidates.push(PathBuf::from(r"C:\npcap-sdk\Lib\x64"));
        candidates.push(PathBuf::from(r"C:\Program Files\Npcap SDK\Lib\x64"));

        let sdk_dir = candidates.into_iter().find(|d| d.join("wpcap.lib").exists());
        if let Some(dir) = sdk_dir {
            println!("cargo:rustc-cfg=has_npcap_sdk");
            println!("cargo:rustc-link-search=native={}", dir.display());
            if target_env == "msvc" {
                println!("cargo:rustc-link-arg=/DELAYLOAD:wpcap.dll");
                println!("cargo:rustc-link-lib=delayimp");
                println!("cargo:rustc-link-lib=wpcap");
            }
        } else if target_env == "msvc" {
            println!("cargo:rustc-link-arg=/DELAYLOAD:wpcap.dll");
            println!("cargo:rustc-link-lib=delayimp");
        }
    }

    let manifest = r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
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
</assembly>"#;

    let windows = tauri_build::WindowsAttributes::new().app_manifest(manifest);
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("failed to run tauri-build");
}
