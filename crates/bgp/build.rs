//! Generate the GoBGP gRPC client from the vendored protos.
//!
//! Only compiled against a build that selects the `gobgp` feature, so a
//! deployment using the mock — which is what `mode observe` runs — needs no
//! protobuf toolchain anywhere near it. Build scripts see the crate's own
//! features as cfgs, which is what lets the optional build-dependencies be
//! referenced at all.
//!
//! `protoc` comes from `protoc-bin-vendored` rather than the host, so it runs
//! on the build machine, every cross target gets it for free, and no
//! contributor has to install anything. The alternative — committing the
//! generated code — would put thousands of lines nobody reads into every diff.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    generate()
}

#[cfg(feature = "gobgp")]
fn generate() -> Result<(), Box<dyn std::error::Error>> {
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

#[cfg(not(feature = "gobgp"))]
fn generate() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
