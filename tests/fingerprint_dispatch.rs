use serde_json::json;
#[test]
fn fingerprint_dispatch() {
    let id = stillpost::client::call("new_identity", &json!({})).unwrap();
    let spki = id["root_spki"].as_str().unwrap();
    let out = stillpost::client::call("fingerprint", &json!({ "spki": spki })).unwrap();
    println!("fingerprint result: {out}");
    assert!(
        out["fingerprint"].is_string(),
        "missing fingerprint key: {out}"
    );
}

/// The account id IS the root fingerprint (§5): SHA-384 over the root
/// key's SPKI — the same derivation the relay's server_id uses. This test
/// pins that identity so a future change to either derivation is a
/// deliberate, visible act.
#[test]
fn account_id_is_the_root_fingerprint() {
    let id = stillpost::client::call("new_identity", &json!({})).unwrap();
    let spki = id["root_spki"].as_str().unwrap();
    // account_id answers with a bare string (legacy shape, kept for the
    // web client); fingerprint answers with an object.
    let acct = stillpost::client::call("account_id", &json!({ "root_spki": spki })).unwrap();
    let fp = stillpost::client::call("fingerprint", &json!({ "spki": spki })).unwrap();
    assert_eq!(
        acct.as_str(),
        fp["fingerprint"].as_str(),
        "account id and root fingerprint are one derivation"
    );
    assert_eq!(
        acct.as_str(),
        id["account_id"].as_str(),
        "new_identity's account id matches the dispatch"
    );
}
