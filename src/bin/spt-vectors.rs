//! Writes the Rust-generated SPT/1 fixture file (self-verified first).

use stillpost::conformance;

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "../testvectors/rust_vectors.json".into());
    let j = conformance::generate().expect("generate");
    conformance::verify(&j).expect("self-verification failed");
    let raw = serde_json::to_string_pretty(&j).expect("serialize");
    std::fs::write(&out, raw + "\n").expect("write");
    eprintln!("wrote {out}");
}
