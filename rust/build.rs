//! Unicorn 2 comes from the Python `unicorn` wheel (raw-dylib import in src/uc.rs, no C build here).
//! Override the folder with UNICORN_LIB_DIR; the DLL is copied next to the executables.
use std::{env, fs, path::PathBuf};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dir = env::var("UNICORN_LIB_DIR").map(PathBuf::from).unwrap_or_else(|_| {
        manifest.join("..").join(".venv").join("Lib").join("site-packages").join("unicorn").join("lib")
    });
    println!("cargo:rerun-if-env-changed=UNICORN_LIB_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    // target/<profile>/ from OUT_DIR = target/<profile>/build/<pkg>/out
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let profile = env::var("PROFILE").unwrap();
    let profile_dir = out.ancestors().find(|p| p.file_name().map(|n| n == profile.as_str()).unwrap_or(false)).unwrap().to_path_buf();
    for target in [profile_dir.clone(), profile_dir.join("deps")] {
        if let Err(e) = fs::copy(dir.join("unicorn.dll"), target.join("unicorn.dll")) {
            println!("cargo:warning=copy unicorn.dll to {}: {e}", target.display());
        }
    }
}
