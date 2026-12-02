use stillpost_protocol::conformance;

#[test]
fn rust_self_conformance() {
    let j = conformance::generate().unwrap();
    conformance::verify(&j).unwrap();
}

/// Committed fixtures from both implementations must verify in Rust.
#[test]
fn committed_vectors() {
    for name in ["go_vectors.json", "rust_vectors.json"] {
        let path = format!("{}/../testvectors/{name}", env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let j: serde_json::Value = serde_json::from_str(&raw).unwrap();
        conformance::verify(&j).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
