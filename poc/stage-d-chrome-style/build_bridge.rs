use std::path::PathBuf;
use std::process::Command;

pub fn build_bridge() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    println!("cargo:rerun-if-env-changed=CEF_ROOT");
    let cef_dir = std::env::var_os("CEF_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join(".cache").join("cef-158.0.7"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let bridge_o = out_dir.join("chrome_style_bridge.o");
    let loader_o = out_dir.join("loader.o");
    let dylib_o = out_dir.join("dylib.o");
    let lib_a = out_dir.join("libchrome_style_bridge.a");

    let compile = |src: &str, out: &PathBuf, extra: &[&str]| {
        let mut compiler = Command::new("clang++");
        if std::env::var_os("CARGO_FEATURE_DOWNLOAD_SURVIVAL").is_some() {
            compiler.arg("-DRB_DOWNLOAD_SURVIVAL");
        }
        let st = compiler
            .args([
                "-I",
                cef_dir.to_str().unwrap(),
                "-std=c++17",
                "-O2",
                "-DOS_MAC",
                "-DWRAPPING_CEF_SHARED",
                "-c",
            ])
            .args(extra)
            .args([src, "-o", out.to_str().unwrap()])
            .status()
            .expect("invoke clang++");
        assert!(st.success(), "clang++ failed on {}", src);
    };

    compile(
        manifest_dir
            .join("chrome_style_bridge.mm")
            .to_str()
            .unwrap(),
        &bridge_o,
        &["-fobjc-arc"],
    );
    compile(
        cef_dir
            .join("libcef_dll/wrapper/cef_scoped_library_loader_mac.mm")
            .to_str()
            .unwrap(),
        &loader_o,
        &["-fobjc-arc"],
    );
    compile(
        cef_dir
            .join("libcef_dll/wrapper/libcef_dll_dylib.cc")
            .to_str()
            .unwrap(),
        &dylib_o,
        &[],
    );

    let st = Command::new("ar")
        .args([
            "rcs",
            lib_a.to_str().unwrap(),
            bridge_o.to_str().unwrap(),
            loader_o.to_str().unwrap(),
            dylib_o.to_str().unwrap(),
        ])
        .status()
        .expect("ar");
    assert!(st.success());

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=chrome_style_bridge");
    println!("cargo:rustc-link-lib=c++");
    println!("cargo:rustc-link-lib=framework=Cocoa");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rerun-if-changed=chrome_style_bridge.mm");
}
