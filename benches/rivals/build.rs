//! Compiles the C rivals that `run.py fetch` placed in `target/src`, with `-O3` for the CPU of
//! this host, as their own benchmarks build them.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Writes the version header that the autotools build of nghttp2 or nghttp3 generates.
fn version(template: &Path, header: &Path, version: &str, number: &str) {
    let text = fs::read_to_string(template).expect("the version template of the rival");
    let text = text
        .replace("@PACKAGE_VERSION@", version)
        .replace("@PACKAGE_VERSION_NUM@", number);
    fs::write(header, text).expect("the generated version header");
}

/// The C files of `directory`, with no file of `skip`.
fn sources(directory: &Path, skip: &[&str]) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(directory)
        .expect("the source directory of the rival")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "c"))
        .filter(|path| !skip.iter().any(|name| path.ends_with(name)))
        .collect();
    files.sort();
    files
}

/// A build with the flags of each C rival.
fn native() -> cc::Build {
    let mut build = cc::Build::new();
    build.opt_level(3).warnings(false).flag_if_supported("-w");
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        build.flag_if_supported("-mcpu=native");
    } else {
        build.flag_if_supported("-march=native");
    }
    build
}

fn main() {
    let here = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets the manifest directory"));
    let src = here.join("target/src");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets the output directory"));
    println!("cargo::rerun-if-changed=src/shim.c");
    println!("cargo::rerun-if-changed=src/http1.c");
    println!("cargo::rerun-if-changed=src/count.c");
    println!("cargo::rerun-if-changed=target/src");
    let generated = out.join("include");
    fs::create_dir_all(generated.join("nghttp2")).expect("the generated include directory");
    fs::create_dir_all(generated.join("nghttp3")).expect("the generated include directory");
    let nghttp2 = src.join("nghttp2/lib");
    let nghttp3 = src.join("nghttp3/lib");
    version(
        &nghttp2.join("includes/nghttp2/nghttp2ver.h.in"),
        &generated.join("nghttp2/nghttp2ver.h"),
        "1.71.0",
        "0x014700",
    );
    version(
        &nghttp3.join("includes/nghttp3/version.h.in"),
        &generated.join("nghttp3/version.h"),
        "1.19.0",
        "0x011300",
    );

    // In a build with the `count` feature, the allocation calls of the shim and of the rivals go to
    // `count.c`. The timed build keeps their own calls.
    let mut build = native();
    if env::var_os("CARGO_FEATURE_COUNT").is_some() {
        for call in ["malloc", "calloc", "realloc", "free", "posix_memalign"] {
            build.define(call, format!("rv_{call}").as_str());
        }
    }
    // The macros that the configure step of nghttp2 and nghttp3 finds on a Unix host.
    for define in [
        "HAVE_ARPA_INET_H",
        "HAVE_NETINET_IN_H",
        "HAVE_UNISTD_H",
        "HAVE_INTTYPES_H",
    ] {
        build.define(define, "1");
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        for define in ["HAVE_ENDIAN_H", "HAVE_BYTESWAP_H"] {
            build.define(define, "1");
        }
        build.define("HAVE_DECL_BE64TOH", "1").define("HAVE_DECL_BSWAP_64", "1");
    } else {
        build.define("HAVE_DECL_BE64TOH", "0").define("HAVE_DECL_BSWAP_64", "0");
    }
    build
        .define("NGHTTP2_STATICLIB", None)
        .define("NGHTTP3_STATICLIB", None)
        .define("XXH_HEADER_NAME", "\"xxhash.h\"")
        .include(&generated)
        .include(src.join("cursed-http/include"))
        .include(src.join("ls-hpack"))
        .include(src.join("ls-qpack"))
        .include(src.join("ls-qpack/deps/xxhash"))
        .include(nghttp2.join("includes"))
        .include(&nghttp2)
        .include(nghttp3.join("includes"))
        .include(&nghttp3)
        .include(nghttp3.join("sfparse"))
        .include(src.join("lightning/include"))
        .file(here.join("src/shim.c"))
        .file(src.join("ls-hpack/lshpack.c"))
        .file(src.join("ls-qpack/lsqpack.c"))
        .file(src.join("ls-qpack/deps/xxhash/xxhash.c"))
        .file(nghttp3.join("sfparse/sfparse.c"))
        .file(src.join("picohttpparser/picohttpparser.c"))
        .files(sources(&nghttp2, &[]))
        .files(sources(&nghttp3, &[]))
        .files(sources(&src.join("lightning/src"), &[]))
        .compile("rivals");
    // The C rivals always use the host CPU, even when Rust uses its default target.
    let wide = cfg_select! {
        target_arch = "x86_64" => {
            std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("avx512vl")
        }
        _ => false,
    };
    println!("cargo::rustc-check-cfg=cfg(fbparse_wide)");
    if wide {
        println!("cargo::rustc-cfg=fbparse_wide");
    }
    let forms: &[(&str, &[&str])] = &[
        ("rv_fbparse", &[]),
        ("rv_fbparse_ymm", &["FP_USE_AVX512"]),
        ("rv_fbparse_zmm", &["FP_USE_AVX512", "FP_USE_ZMM"]),
    ];
    for (name, macros) in &forms[..if wide { 3 } else { 1 }] {
        let mut form = native();
        for name in *macros {
            form.define(name, None);
        }
        form.define("RV_FBPARSE", *name)
            .include(src.join("cursed-http/include"))
            .include(src.join("picohttpparser"))
            .include(src.join("lightning/include"))
            .file(here.join("src/http1.c"))
            .compile(name);
    }
    // After the rivals: a GNU linker takes from a static library only what the libraries before it
    // need.
    cc::Build::new()
        .opt_level(3)
        .file(here.join("src/count.c"))
        .compile("count");
}
