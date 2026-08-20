//! Generate the GoBGP gRPC client from the vendored protos.
//!
//! Only runs when the `gobgp` feature is on, so a deployment using the embedded
//! speaker — or the mock, which is what `mode observe` uses — compiles without
//! a protobuf toolchain anywhere near it.
//!
//! `protoc` comes from `protoc-bin-vendored` rather than the host. It runs on
//! the build machine, so every cross target gets it for free and no contributor
//! has to install anything. The alternative, committing the generated code,
//! would mean thousands of lines nobody reads in every diff.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");

    if std::env::var("CARGO_FEATURE_GOBGP").is_err() {
        return Ok(());
    }

    // prost-build shells out to protoc. Pointing it at the vendored binary is
    // what keeps `cargo build` working on a machine that has never heard of
    // protobuf.
    unsafe {
        std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    }

    tonic_prost_build::configure()
        // Client only. filterframe drives a speaker; it never is one.
        .build_server(false)
        .compile_protos(
            &[
                "proto/gobgp.proto",
                "proto/attribute.proto",
                "proto/capability.proto",
                "proto/common.proto",
                "proto/extcom.proto",
                "proto/nlri.proto",
            ],
            &["proto/"],
        )?;
    Ok(())
}
