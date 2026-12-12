//! Repository hygiene gates: source text stays plain ASCII punctuation and
//! both crate roots forbid unsafe code.

use std::fs;
use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "target" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn is_forbidden(c: char) -> bool {
    let cp = c as u32;
    // U+2013 and U+2014 dashes, plus pictographic and symbol blocks.
    cp == 0x2013
        || cp == 0x2014
        || (0x2600..=0x27BF).contains(&cp)
        || (0x1F000..=0x1FAFF).contains(&cp)
        || cp == 0xFE0F
}

#[test]
fn no_typographic_dashes_or_pictographs_anywhere() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk(root, &mut files);
    assert!(files.len() > 10);
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            panic!("{} is not UTF-8 text", file.display());
        };
        if let Some((line, c)) = text
            .lines()
            .enumerate()
            .find_map(|(i, l)| l.chars().find(|c| is_forbidden(*c)).map(|c| (i + 1, c)))
        {
            panic!(
                "{}:{line} contains forbidden character U+{:04X}",
                file.display(),
                c as u32
            );
        }
    }
}

#[test]
fn crate_roots_forbid_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in ["src/lib.rs", "src/main.rs"] {
        let text = fs::read_to_string(root.join(file)).unwrap();
        assert!(text.contains("#![forbid(unsafe_code)]"), "{file}");
    }
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        assert!(!text.contains("unsafe {"), "{}", file.display());
    }
}
