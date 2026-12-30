//! Privacy regression guard: production code across the workspace must never read or record
//! client IP addresses, peer socket addresses, or proxy forwarding headers.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// Patterns that must never appear in non-test production source code across `crates/` and `bin/`.
const FORBIDDEN: &[&str] = &[
    "client.address",
    "TcpConnectInfo",
    "TlsConnectInfo",
    ".remote_addr(",
    ".peer_addr(",
    ".remote_ip",
    "x-forwarded-for",
    "x-real-ip",
    "include_headers(true)",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            if name == "tests" || name == "benches" || name == "examples" || name == "test_utils" {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
            if stem == "tests" || stem.ends_with("_tests") || stem == "test_utils" {
                continue;
            }
            out.push(path);
        }
    }
}

/// Returns the production portion of `source` (everything before an inline `#[cfg(test)]` test
/// module declaration).
fn production_slice(source: &str) -> &str {
    source.split_once("\n#[cfg(test)]\nmod tests").map_or(source, |(prod, _)| prod)
}

#[test]
fn production_sources_never_record_client_ips() {
    let workspace_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let mut files = Vec::new();
    for root in ["crates", "bin"] {
        collect_rs_files(&workspace_root.join(root), &mut files);
    }
    assert!(!files.is_empty(), "expected workspace source files");

    let mut violations = Vec::new();
    for path in files {
        let source = fs::read_to_string(&path).unwrap();
        let prod = production_slice(&source);
        let rel = path.strip_prefix(&workspace_root).unwrap().display();
        for (line_no, line) in prod.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            for pattern in FORBIDDEN {
                if trimmed.contains(pattern) || lower.contains(&pattern.to_ascii_lowercase()) {
                    violations.push(format!("{rel}:{}: matched `{pattern}`", line_no + 1));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden client IP patterns found in production code:\n{}",
        violations.join("\n")
    );
}
