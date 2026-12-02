use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=native/macos.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=../ui");
        println!("cargo:rerun-if-changed=../scripts/make-ui-icons.swift");
        let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        let frontend = output.join("macos-ui");
        if frontend.exists() {
            fs::remove_dir_all(&frontend).expect("clear generated macOS frontend");
        }
        let status = Command::new("swift")
            .arg("-module-cache-path")
            .arg(output.join("swift-module-cache"))
            .args(["../scripts/make-ui-icons.swift", "../ui"])
            .arg(&frontend)
            .status()
            .expect("run Swift from the Xcode Command Line Tools");
        assert!(status.success(), "could not generate macOS icons");

        // Tauri 的构建脚本和 generate_context! 宏分别读取配置，两者都应嵌入 macOS 副本。
        let mut config: serde_json::Value = env::var("TAURI_CONFIG")
            .ok()
            .map(|value| serde_json::from_str(&value).expect("parse TAURI_CONFIG"))
            .unwrap_or_default();
        config["build"]["frontendDist"] = serde_json::json!(frontend);
        env::set_var("TAURI_CONFIG", config.to_string());
        println!("cargo:rustc-env=TAURI_CONFIG={config}");

        cc::Build::new()
            .file("native/macos.m")
            .flag("-fobjc-arc")
            .compile("protoorigin_native");
        for framework in ["AppKit", "Foundation", "Security", "CoreGraphics"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=native/windows.c");
        println!("cargo:rerun-if-changed=native/windows-hello.c");
        println!("cargo:rerun-if-changed=native/windows-ipc.c");
        cc::Build::new()
            .file("native/windows.c")
            .file("native/windows-hello.c")
            .flag_if_supported("/utf-8")
            .compile("protoorigin_native");
        cc::Build::new()
            .file("native/windows-ipc.c")
            .compile("protoorigin_ipc");
        for library in ["user32", "comctl32", "wtsapi32", "advapi32", "ncrypt"] {
            println!("cargo:rustc-link-lib={library}");
        }
    }
    tauri_build::build();
}
