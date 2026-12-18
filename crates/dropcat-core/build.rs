use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let assets_dir = manifest_dir.join("../../assets/builtin-stickers");
    let png_dir = assets_dir.join("png");
    println!("cargo:rerun-if-changed={}", assets_dir.display());
    println!("cargo:rerun-if-changed={}", png_dir.display());

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(read_dir) = fs::read_dir(&png_dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("png") {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            println!("cargo:rerun-if-changed={}", path.display());
            files.push((format!("png/{name}"), path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let pack_path = out_dir.join("builtin_pack.bin");
    let mut out = fs::File::create(&pack_path).expect("create builtin pack");
    out.write_all(b"DCPK").expect("write pack magic");
    out.write_all(&1u32.to_le_bytes()).expect("write pack version");
    out.write_all(&(files.len() as u32).to_le_bytes())
        .expect("write pack count");
    for (name, path) in &files {
        let bytes = fs::read(path).unwrap_or_else(|err| panic!("读取内置贴纸失败 {}: {err}", path.display()));
        let name_bytes = name.as_bytes();
        out.write_all(&(name_bytes.len() as u32).to_le_bytes())
            .expect("write name length");
        out.write_all(name_bytes).expect("write name");
        out.write_all(&(bytes.len() as u64).to_le_bytes())
            .expect("write data length");
        out.write_all(&bytes).expect("write data");
    }
    let _ = Path::new(&pack_path);
}
