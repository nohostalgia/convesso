//! Builds mlkem-native (`mlkem-native/`, the pinned release that `vendor.sh`
//! copies) as one compilation unit with convesso's configuration
//! (`csrc/convesso_mlkem_config.h`): the portable C on every target.

use std::env;

fn main() {
    let mut build = cc::Build::new();
    build
        .file("csrc/convesso_mlkem.c")
        .include("csrc")
        .include("mlkem-native/mlkem")
        .warnings(true);

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        // The boards, with the target's GCC: small code, no C library, and
        // each function's stack and calls written beside the object (`.ci`),
        // for `scripts/stack.py`.
        build
            .opt_level_str("s")
            .flag("-ffreestanding")
            .flag("-fcallgraph-info=su");
    }

    build.compile("convesso_mlkem");

    println!("cargo:rerun-if-changed=csrc");
    println!("cargo:rerun-if-changed=mlkem-native");
    println!("cargo:rerun-if-changed=build.rs");
}
