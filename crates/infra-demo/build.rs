// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
//! Range l'interface déjà construite (dist/ui) dans le programme.
use std::fmt::Write;
use std::path::{Path, PathBuf};

fn walk(d: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() { walk(&p, out) } else { out.push(p) }
    }
}

fn main() {
    let ui = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../dist/ui").canonicalize().expect("lancer d'abord scripts/build-ui.sh");
    println!("cargo:rerun-if-changed={}", ui.display());
    let mut files = Vec::new();
    walk(&ui, &mut files);
    let mut s = "pub static FILES: &[(&str, &[u8])] = &[\n".to_owned();
    for f in &files {
        let name = f.strip_prefix(&ui).unwrap().to_str().unwrap().replace('\\', "/");
        writeln!(s, "({:?}, include_bytes!({:?})),", format!("/{name}"), f.display().to_string()).unwrap();
    }
    s += "];\n";
    std::fs::write(Path::new(&std::env::var("OUT_DIR").unwrap()).join("files.rs"), s).unwrap();
}
