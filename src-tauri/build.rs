fn main() {
    println!("cargo:rerun-if-changed=../ui");
    println!("cargo:rerun-if-changed=native/macos.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("native/macos.m")
            .flag("-fobjc-arc")
            .compile("protoorigin_native");
        for framework in [
            "AppKit",
            "Foundation",
            "Security",
            "CoreGraphics",
            "IOKit",
            "LocalAuthentication",
            "LocalAuthenticationEmbeddedUI",
        ] {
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
            .flag_if_supported("/utf-8")
            .compile("protoorigin_ipc");
        for library in ["user32", "comctl32", "wtsapi32", "advapi32", "ncrypt"] {
            println!("cargo:rustc-link-lib={library}");
        }
    }
    tauri_build::build();
}
