//! SPT/1 cross-implementation fixtures (product plan §10, Phase 0 exit
//! gate). Same JSON schema as the Go `conformance` package; see that
//! package for the field list. Each implementation generates a file and
//! verifies the other's.

use serde_json::{json, Value as Json};

use crate::cbor::{self, Value};
use crate::crypto::{self, DecapKey, SignKey};
use crate::envelope::{self, Class, Envelope};
use crate::protocol::{self, Manifest, PeerMessage};
use crate::{bail, cms, cose, Error, Result};

pub const PEER_TEXT: &str = "Stillpost SPT/1 conformance: the relay must never read this.";
const CREATED: u64 = 1_796_040_000;
const EXPIRES: u64 = CREATED + 600;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("conformance: odd-length hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::new("conformance: bad hex")))
        .collect()
}

fn field<'a>(j: &'a Json, path: &[&str]) -> Result<&'a str> {
    let mut cur = j;
    for p in path {
        cur = cur.get(p).ok_or_else(|| Error::new(format!("conformance: missing {}", path.join("."))))?;
    }
    cur.as_str().ok_or_else(|| Error::new(format!("conformance: {} is not a string", path.join("."))))
}

fn hexfield(j: &Json, path: &[&str]) -> Result<Vec<u8>> {
    unhex(field(j, path)?)
}

struct Keys {
    root: SignKey,
    sign: SignKey,
    enc: DecapKey,
}

fn party_keys(j: &Json, who: &str) -> Result<Keys> {
    Ok(Keys {
        root: crypto::mldsa_from_seed(&hexfield(j, &[who, "root_seed"])?)?,
        sign: crypto::mldsa_from_seed(&hexfield(j, &[who, "sign_seed"])?)?,
        enc: crypto::mlkem_from_seed(&hexfield(j, &[who, "enc_seed"])?)?,
    })
}

fn new_party() -> Result<(Json, Keys)> {
    let (rs, ss, es) = (crypto::random_vec(32)?, crypto::random_vec(32)?, crypto::random_vec(64)?);
    let k = Keys {
        root: crypto::mldsa_from_seed(&rs)?,
        sign: crypto::mldsa_from_seed(&ss)?,
        enc: crypto::mlkem_from_seed(&es)?,
    };
    let root = crypto::mldsa_spki(&k.root);
    let j = json!({
        "root_seed": hex(&rs), "sign_seed": hex(&ss), "enc_seed": hex(&es),
        "root_spki": hex(&root), "account_id": hex(&crypto::account_id(&root)),
        "signing_spki": hex(&crypto::mldsa_spki(&k.sign)),
        "encryption_spki": hex(&crypto::mlkem_spki(&k.enc)),
    });
    Ok((j, k))
}

pub fn cbor_vector() -> Result<Vec<u8>> {
    cbor::encode(&Value::Map(vec![
        (Value::Uint(13), Value::Bytes(vec![1])),
        (Value::Uint(0), Value::Uint(1)),
        (Value::Uint(7), Value::Text("x".into())),
        (Value::NInt(-7), Value::Uint(3)),
    ]))
}

/// Generates a Rust-produced fixture file.
pub fn generate() -> Result<Json> {
    let (a, ak) = new_party()?;
    let (b, _) = new_party()?;
    let pk_seed = crypto::random_vec(64)?;
    let pk_dk = crypto::mlkem_from_seed(&pk_seed)?;
    let pk_spki = crypto::mlkem_spki(&pk_dk);
    let pk_ski = crypto::fingerprint(&pk_spki);

    let a_id = hexfield(&json!({"a": a}), &["a", "account_id"])?;
    let b_id = hexfield(&json!({"b": b}), &["b", "account_id"])?;
    let conv = crypto::conversation_id(&a_id, &b_id)?;

    let dev_a = crypto::random_vec(16)?;
    let sign_spki = crypto::mldsa_spki(&ak.sign);
    let enc_spki = crypto::mlkem_spki(&ak.enc);
    let root_spki = crypto::mldsa_spki(&ak.root);
    let mf = protocol::encode_manifest(&Manifest {
        account_id: a_id.clone(),
        device_id: dev_a.clone(),
        signing_fingerprint: crypto::fingerprint(&sign_spki),
        encryption_fingerprint: crypto::fingerprint(&enc_spki),
        created_at: CREATED,
        epoch: 1,
        status: 0,
        valid_from: CREATED,
        valid_until: CREATED + 7 * 86400,
        label: None,
    })?;
    let manifest = cose::sign(
        &ak.root,
        &crypto::fingerprint(&root_spki),
        &mf,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;

    let payload = protocol::encode_peer_message(&PeerMessage {
        conversation_id: conv.clone(),
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: CREATED,
        text: Some(PEER_TEXT.into()),
        ..Default::default()
    })?;
    let ek = crypto::parse_mlkem_spki(&pk_spki)?;
    let cms_der = cms::encrypt(&payload, &pk_ski, &ek)?;
    let env = Envelope {
        class: Class::PeerMessage,
        message_id: crypto::random_vec(16)?,
        request_id: None,
        sender_account_id: Some(a_id.clone()),
        sender_device_id: Some(dev_a.clone()),
        sender_server_id: None,
        recipient_account_id: Some(b_id.clone()),
        recipient_device_id: Some(crypto::random_vec(16)?),
        recipient_server_id: None,
        sequence: None,
        created_at: CREATED,
        expires_at: EXPIRES,
        cms: cms_der,
    };
    let peer = envelope::build(&env, &ak.sign)?;

    let mut tampered = peer.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 1;
    let s1 = cose::parse(&peer)?;
    let kid = crypto::fingerprint(&sign_spki);
    let mut outer = cbor::decode(&s1.payload)?;
    if let Value::Map(pairs) = &mut outer {
        pairs.push((Value::Uint(99), Value::Uint(1)));
    }
    let unknown = cose::sign(&ak.sign, &kid, &cbor::encode(&outer)?, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    let wrong_aad = cose::sign(&ak.sign, &kid, &s1.payload, b"Stillpost SPT/1 Wrong", crypto::CONTENT_TYPE)?;

    Ok(json!({
        "generator": "rust",
        "a": a, "b": b,
        "b_prekey": {"seed": hex(&pk_seed), "spki": hex(&pk_spki), "ski": hex(&pk_ski)},
        "conversation_id": hex(&conv),
        "manifest_a": hex(&manifest),
        "manifest_a_device_id": hex(&dev_a),
        "peer_text": PEER_TEXT,
        "peer_envelope": hex(&peer),
        "peer_envelope_tampered": hex(&tampered),
        "envelope_unknown_label": hex(&unknown),
        "envelope_wrong_aad": hex(&wrong_aad),
        "cbor_vector": hex(&cbor_vector()?),
        "profile_a": profile_vectors(&ak.root, &root_spki, &a_id)?.0,
        "profile_a_envelope_aad": profile_vectors(&ak.root, &root_spki, &a_id)?.1,
    }))
}

/// Verifies every positive and negative vector of a fixture file.
pub const PROFILE_NAME: &str = "Zoë Ångström";

fn profile_records() -> Json {
    json!({
        "name": PROFILE_NAME, "description": "Line one.\nLine two — ok.",
        "url": "https://example.org/z", "com.x": "zoe_a", "org.mastodon": "zoe@example.social",
        "avatar": {"media_type": "image/webp", "digest": hex(&crypto::fingerprint(b"avatar")), "length": 6},
    })
}

/// Valid profile (sequence 3) and the same payload under the envelope AAD.
fn profile_vectors(root: &crypto::SignKey, root_spki: &[u8], account: &[u8]) -> Result<(String, String)> {
    let good = crate::profile::sign(root, root_spki, account, &profile_records(), 3, CREATED)?;
    let rec = unhex(good["record"].as_str().unwrap_or(""))?;
    let s1 = cose::parse(&rec)?;
    let bad = cose::sign(root, &crypto::fingerprint(root_spki), &s1.payload, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    Ok((hex(&rec), hex(&bad)))
}

fn verify_profile(j: &Json) -> Result<()> {
    let root = hexfield(j, &["a", "root_spki"])?;
    let p = crate::profile::verify(&root, &hexfield(j, &["profile_a"])?)?;
    if p["sequence"] != 3 || p["records"]["name"] != PROFILE_NAME || p["records"]["avatar"]["length"] != 6 {
        bail!("profile: contents differ");
    }
    if !p["ignored"].as_array().is_some_and(|a| a.is_empty()) {
        bail!("profile: validator rejected keys: {}", p["ignored"]);
    }
    if crate::profile::verify(&root, &hexfield(j, &["profile_a_envelope_aad"])?).is_ok() {
        bail!("profile: envelope-AAD signature verified as a profile");
    }
    Ok(())
}

pub fn verify(j: &Json) -> Result<()> {
    verify_profile(j)?;
    // 1. Identity derivations from seeds.
    for who in ["a", "b"] {
        let k = party_keys(j, who)?;
        let root = crypto::mldsa_spki(&k.root);
        if hex(&root) != field(j, &[who, "root_spki"])? {
            bail!("{who}: root SPKI derived from seed differs");
        }
        if hex(&crypto::account_id(&root)) != field(j, &[who, "account_id"])? {
            bail!("{who}: account ID differs");
        }
        if hex(&crypto::mldsa_spki(&k.sign)) != field(j, &[who, "signing_spki"])? {
            bail!("{who}: signing SPKI differs");
        }
        if hex(&crypto::mlkem_spki(&k.enc)) != field(j, &[who, "encryption_spki"])? {
            bail!("{who}: encryption SPKI differs");
        }
    }
    let pk_dk = crypto::mlkem_from_seed(&hexfield(j, &["b_prekey", "seed"])?)?;
    let pk_spki = crypto::mlkem_spki(&pk_dk);
    if hex(&pk_spki) != field(j, &["b_prekey", "spki"])?
        || hex(&crypto::fingerprint(&pk_spki)) != field(j, &["b_prekey", "ski"])?
    {
        bail!("prekey: derived SPKI/SKI differs");
    }
    let a_id = hexfield(j, &["a", "account_id"])?;
    let b_id = hexfield(j, &["b", "account_id"])?;
    if hex(&crypto::conversation_id(&a_id, &b_id)?) != field(j, &["conversation_id"])? {
        bail!("conversation ID differs");
    }

    // 2. Deterministic CBOR.
    if hex(&cbor_vector()?) != field(j, &["cbor_vector"])? {
        bail!("cbor vector differs");
    }

    // 3. Manifest.
    let root_pub = crypto::parse_mldsa_spki(&hexfield(j, &["a", "root_spki"])?)?;
    let ms = cose::parse(&hexfield(j, &["manifest_a"])?)?;
    ms.verify(&root_pub, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    let mf = protocol::parse_manifest(&ms.payload)?;
    let a_sign = hexfield(j, &["a", "signing_spki"])?;
    let a_enc = hexfield(j, &["a", "encryption_spki"])?;
    if mf.account_id != a_id
        || hex(&mf.device_id) != field(j, &["manifest_a_device_id"])?
        || mf.signing_fingerprint != crypto::fingerprint(&a_sign)
        || mf.encryption_fingerprint != crypto::fingerprint(&a_enc)
    {
        bail!("manifest: bindings differ");
    }

    // 4. Peer envelope.
    let sign_pub = crypto::parse_mldsa_spki(&a_sign)?;
    let (env, s1) = envelope::open(&hexfield(j, &["peer_envelope"])?)?;
    if env.class != Class::PeerMessage
        || env.sender_account_id.as_deref() != Some(&a_id[..])
        || env.recipient_account_id.as_deref() != Some(&b_id[..])
    {
        bail!("peer: routing fields differ");
    }
    if s1.kid()? != crypto::fingerprint(&a_sign) {
        bail!("peer: kid is not the sender signing-key fingerprint");
    }
    envelope::verify(&s1, &sign_pub)?;
    let pt = cms::decrypt(&env.cms, &hexfield(j, &["b_prekey", "ski"])?, &pk_dk)?;
    let pm = protocol::parse_peer_message(&pt)?;
    if pm.text.as_deref() != Some(field(j, &["peer_text"])?) || hex(&pm.conversation_id) != field(j, &["conversation_id"])? {
        bail!("peer: decrypted content differs");
    }
    let bk = party_keys(j, "b")?;
    if cms::decrypt(&env.cms, &[], &bk.enc).is_ok() {
        bail!("peer: long-term key decrypted a prekey-addressed message");
    }

    // 5. Negative vectors.
    if let Ok((_, s)) = envelope::open(&hexfield(j, &["peer_envelope_tampered"])?) {
        if envelope::verify(&s, &sign_pub).is_ok() {
            bail!("negative: tampered signature verified");
        }
    }
    if envelope::open(&hexfield(j, &["envelope_unknown_label"])?).is_ok() {
        bail!("negative: unknown outer label accepted");
    }
    if let Ok((_, s)) = envelope::open(&hexfield(j, &["envelope_wrong_aad"])?) {
        if envelope::verify(&s, &sign_pub).is_ok() {
            bail!("negative: wrong-AAD signature verified");
        }
    }
    Ok(())
}
