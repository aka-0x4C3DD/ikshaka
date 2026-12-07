#![forbid(unsafe_code)]

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/velociraptor_api.proto");
    println!("cargo:rerun-if-env-changed=PROTOC");

    let mut config = tonic_prost_build::Config::new();
    if std::env::var_os("PROTOC").is_none() {
        let system_protoc = Path::new("/usr/bin/protoc");
        if system_protoc.is_file() {
            config.protoc_executable(system_protoc);
        }
    }

    tonic_prost_build::configure().compile_with_config(
        config,
        &["proto/velociraptor_api.proto"],
        &["proto"],
    )?;
    Ok(())
}
