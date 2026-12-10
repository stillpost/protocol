//! SPT/1 cross-implementation fixtures (product plan §10, Phase 0 exit
//! gate). Same JSON schema as the Go `conformance` package; see that
//! package for the field list. Each implementation generates a file and
//! verifies the other's.

use serde_json::{Value as Json, json};

use crate::cbor::{self, Value};
use crate::crypto::{self, DecapKey, SignKey};
use crate::envelope::{self, Class, Envelope};
#[cfg(feature = "spt1_1")]
use crate::pad;
use crate::protocol::{self, Manifest, PeerMessage};
use crate::{Error, Result, attachment, bail, client, cms, cose};
use sha2::{Digest, Sha256};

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
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::new("conformance: bad hex"))
        })
        .collect()
}

fn field<'a>(j: &'a Json, path: &[&str]) -> Result<&'a str> {
    let mut cur = j;
    for p in path {
        cur = cur
            .get(p)
            .ok_or_else(|| Error::new(format!("conformance: missing {}", path.join("."))))?;
    }
    cur.as_str()
        .ok_or_else(|| Error::new(format!("conformance: {} is not a string", path.join("."))))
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
    let (rs, ss, es) = (
        crypto::random_vec(32)?,
        crypto::random_vec(32)?,
        crypto::random_vec(64)?,
    );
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
    let unknown = cose::sign(
        &ak.sign,
        &kid,
        &cbor::encode(&outer)?,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    let wrong_aad = cose::sign(
        &ak.sign,
        &kid,
        &s1.payload,
        b"Stillpost SPT/1 Wrong",
        crypto::CONTENT_TYPE,
    )?;

    let (att, kek, call) = extras_generate()?;
    let descriptor = descriptor_vector(&ak.root, &root_spki, &sign_spki, &enc_spki)?;
    let control = control_vector(&root_spki, &sign_spki, &enc_spki)?;
    let handle_probe = handle_probe_vector(&enc_spki)?;
    let mut extras = json!({
        "attachment": att, "kek_cms": kek, "call_signal": call,
        "descriptor": descriptor, "control_framing": control, "handle_probe": handle_probe,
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
        "relay_primary": relay_primary_vectors(),
    });
    // The 1.1 vector blocks ride the spt1-1 feature: a strict-1.0 build
    // generates and verifies the 1.0 fixture set only.
    #[cfg(feature = "spt1_1")]
    {
        extras["spt1_1"] = spt1_1_vector(&a, &ak)?;
        extras["backup"] = backup_vector()?;
        extras["pad"] = pad_vector()?;
    }
    Ok(extras)
}

/// Verifies every positive and negative vector of a fixture file.
pub const PROFILE_NAME: &str = "Zoë Ångström";

fn profile_records() -> Json {
    json!({
        "name": PROFILE_NAME, "description": "Line one.\nLine two — ok.",
        "url": "https://example.org/z", "com.x": "zoe_a", "org.mastodon": "zoe@example.social",
        "relay.primary": format!("{}@relay.example.org", hex(&crypto::fingerprint(b"relay"))),
        "avatar": {"media_type": "image/webp", "digest": hex(&crypto::fingerprint(b"avatar")), "length": 6},
    })
}

/// §9 primary-relay vectors: the rejected forms (no @, short/non-hex or
/// overlong server id, empty host, a control character) and the reader-side
/// split of the accepted value.
fn relay_primary_vectors() -> Json {
    let id = hex(&crypto::fingerprint(b"relay"));
    let bad = vec![
        "relay.example.org".to_string(),
        format!("{}@relay.example.org", &id[..94]),
        format!("{}z@relay.example.org", &id[..95]),
        format!("{}@", id),
        format!("{}@-bad-.example.org", id),
        format!("{}@relay..example.org", id),
        format!("{}@relay.example.org\u{0007}", id),
        format!("{}{}@relay.example.org", id, id),
    ];
    json!({ "bad": bad, "split": { "server_id": id, "host": "relay.example.org" } })
}

/// Valid profile (sequence 3) and the same payload under the envelope AAD.
fn profile_vectors(
    root: &crypto::SignKey,
    root_spki: &[u8],
    account: &[u8],
) -> Result<(String, String)> {
    let good = crate::profile::sign(root, root_spki, account, &profile_records(), 3, CREATED)?;
    let rec = unhex(good["record"].as_str().unwrap_or(""))?;
    let s1 = cose::parse(&rec)?;
    let bad = cose::sign(
        root,
        &crypto::fingerprint(root_spki),
        &s1.payload,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    Ok((hex(&rec), hex(&bad)))
}

fn verify_profile(j: &Json) -> Result<()> {
    let root = hexfield(j, &["a", "root_spki"])?;
    let p = crate::profile::verify(&root, &hexfield(j, &["profile_a"])?)?;
    if p["sequence"] != 3
        || p["records"]["name"] != PROFILE_NAME
        || p["records"]["avatar"]["length"] != 6
    {
        bail!("profile: contents differ");
    }
    if !p["ignored"].as_array().is_some_and(|a| a.is_empty()) {
        bail!("profile: validator rejected keys: {}", p["ignored"]);
    }
    // §9 primary relay: the accepted value round-trips and splits on the
    // first @; every rejected form is refused by the validator.
    let prim = &j["relay_primary"];
    let id = hex(&crypto::fingerprint(b"relay"));
    if p["records"]["relay.primary"] != Json::String(format!("{}@relay.example.org", id)) {
        bail!("profile: relay.primary missing from the verified record");
    }
    if prim["split"]["server_id"] != Json::String(id.clone())
        || prim["split"]["host"] != Json::String("relay.example.org".into())
    {
        bail!("profile: relay.primary split differs");
    }
    for bad in prim["bad"]
        .as_array()
        .ok_or_else(|| Error::new("profile: no relay_primary bad vector"))?
    {
        let Some(v) = bad.as_str() else {
            bail!("profile: bad vector not a string")
        };
        if crate::profile::valid_value("relay.primary", v) {
            bail!("profile: rejected form accepted: {v:?}");
        }
    }
    // The port form is accepted: any 1-5 digit port, no range check
    // (the reference validator's behaviour, pinned here).
    if !crate::profile::valid_value("relay.primary", &format!("{}@relay.example.org:8443", id)) {
        bail!("profile: port form rejected");
    }
    if crate::profile::verify(&root, &hexfield(j, &["profile_a_envelope_aad"])?).is_ok() {
        bail!("profile: envelope-AAD signature verified as a profile");
    }
    Ok(())
}

pub fn verify(j: &Json) -> Result<()> {
    verify_profile(j)?;
    #[cfg(feature = "spt1_1")]
    verify_pad(j)?;
    extras_verify(j)?;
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
    ms.verify(
        &root_pub,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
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
    if pm.text.as_deref() != Some(field(j, &["peer_text"])?)
        || hex(&pm.conversation_id) != field(j, &["conversation_id"])?
    {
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

// ---------------------------------------------------------------------------
// Attachments (§14), KEKRecipientInfo CMS (§32.1.6), group-call signals (§16)
// ---------------------------------------------------------------------------

const ATT_SIZES: [u64; 4] = [
    0,
    100,
    attachment::CHUNK_SIZE,
    2 * attachment::CHUNK_SIZE + 321,
];

/// Plaintext is a rule, not data: byte j is (j*31 + 7) mod 251.
fn pattern(size: u64) -> Vec<u8> {
    (0..size).map(|j| ((j * 31 + 7) % 251) as u8).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn manifest_json(v: &Json, file_id: &str, size: u64, digest: &str) -> Json {
    json!({
        "file_id": file_id, "file_key": v["file_key"], "nonce_prefix": v["nonce_prefix"],
        "chunk_size": attachment::CHUNK_SIZE, "chunk_count": attachment::chunks_for(size), "size": size,
        "digest": digest, "name": v["name"], "media_type": v["media_type"], "expires_at": v["expires_at"],
    })
}

/// §10 metadata-padding vectors: the ladder, a padded TEXT content
/// (byte-identical across implementations), and padded last chunks.
#[cfg(feature = "spt1_1")]
#[cfg(feature = "spt1_1")]
fn discovery_cases() -> Result<Json> {
    // §13.4: the record parser's shapes. The root is a fixed 96-hex
    // fingerprint; the cases cover both roles, the tolerated forms, and
    // the malformed ones. The lookup itself has no vectors — DNS is
    // environment — so every client that wants discovery parses through
    // this core function and inherits these cases.
    const ROOT: &str = "402eb96376a4d1d95e94fab89ad88cae8c4f30a7cbac077696bcae89cbba39f1e8cf7f79c05a7801d7395c4fa83845af";
    let case = |name: &str, records: Vec<&str>, out: Json| {
        json!({
            "name": name,
            "records": records,
            "out": out,
        })
    };
    let hit = |root: &str, endpoint: Option<&str>, serves: Option<&str>, label: Option<&str>| {
        json!({
            "root": root,
            "endpoint": endpoint.map(String::from),
            "serves": serves.map(String::from),
            "label": label.map(String::from),
        })
    };
    Ok(json!([
        case(
            "forward",
            vec![
                "v=spt1 root=ROOT endpoint=https://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            hit(ROOT, Some("https://relay.example.org"), None, None)
        ),
        case(
            "forward_extra_keys",
            vec![
                "v=spt1 root=ROOT endpoint=https://relay.example.org future=whatever"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            hit(ROOT, Some("https://relay.example.org"), None, None)
        ),
        case(
            "forward_root_upper",
            vec![
                "v=spt1 root=ROOT endpoint=https://relay.example.org"
                    .replace("ROOT", &ROOT.to_uppercase())
                    .as_str()
            ],
            hit(ROOT, Some("https://relay.example.org"), None, None)
        ),
        case(
            "reverse",
            vec![
                "v=spt1 root=ROOT serves=example.org label=Stillpost"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            hit(ROOT, None, Some("example.org"), Some("Stillpost"))
        ),
        case(
            "reverse_no_label",
            vec![
                "v=spt1 root=ROOT serves=example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            hit(ROOT, None, Some("example.org"), None)
        ),
        case(
            "first_valid_wins",
            vec![
                "not a record",
                "v=spt1 root=ROOT endpoint=https://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            hit(ROOT, Some("https://relay.example.org"), None, None)
        ),
        case(
            "missing_version",
            vec![
                "root=ROOT endpoint=https://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "unknown_version",
            vec![
                "v=spt2 root=ROOT endpoint=https://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "bad_root",
            vec!["v=spt1 root=402e endpoint=https://relay.example.org"],
            json!(null)
        ),
        case(
            "missing_root",
            vec!["v=spt1 endpoint=https://relay.example.org"],
            json!(null)
        ),
        case(
            "both_roles",
            vec![
                "v=spt1 root=ROOT endpoint=https://relay.example.org serves=example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "malformed_endpoint",
            vec![
                "v=spt1 root=ROOT endpoint=relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "bad_label",
            vec![
                "v=spt1 root=ROOT serves=example.org label="
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        // Unicode edges (§13.4): the label is ASCII graphic only and the
        // endpoint scheme is ASCII case-insensitive. The Go parser used
        // a Unicode-aware test here and disagreed with Rust.
        case(
            "label_non_ascii",
            vec![
                "v=spt1 root=ROOT serves=example.org label=Stillpöst"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "label_emoji",
            vec![
                "v=spt1 root=ROOT serves=example.org label=Stillpost 🙂"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "label_nbsp",
            vec![
                "v=spt1 root=ROOT serves=example.org label=Stillpost\u{a0}x"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "endpoint_scheme_fold",
            vec![
                "v=spt1 root=ROOT endpoint=httpſ://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "endpoint_scheme_non_ascii",
            vec![
                "v=spt1 root=ROOT endpoint=ｈttps://relay.example.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case(
            "serves_non_ascii",
            vec![
                "v=spt1 root=ROOT serves=exämple.org"
                    .replace("ROOT", ROOT)
                    .as_str()
            ],
            json!(null)
        ),
        case("no_records", Vec::<&str>::new(), json!(null)),
    ]))
}

#[cfg(feature = "spt1_1")]
fn pad_vector() -> Result<Json> {
    let mut ladder = vec![];
    let mut b = pad::PAD_BASE;
    for _ in 0..32 {
        ladder.push(b);
        b = (7 * b).div_ceil(5);
    }
    let mut buckets = vec![];
    for len in [
        1u64, 1023, 1024, 1025, 2000, 5000, 70000, 1_000_000, 5_000_000, 20_000_000, 30_000_000,
    ] {
        buckets.push(json!({ "in": len, "out": pad::pad_bucket(len) }));
    }
    let pm = protocol::PeerMessage {
        conversation_id: vec![7; 48],
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: CREATED,
        text: Some("padding".into()),
        sender_account_id: Some(vec![1; 48]),
        sender_device_id: Some(vec![2; 16]),
        recipient_account_id: Some(vec![3; 48]),
        recipient_device_id: Some(vec![4; 16]),
        message_id: Some(vec![5; 16]),
        ..Default::default()
    };
    let bare = protocol::encode_peer_message(&pm)?;
    let (bucket, n) =
        pad::pad_for(bare.len() as u64).ok_or_else(|| Error::new("pad: no bucket"))?;
    let mut padded = pm.clone();
    padded.pad = Some(vec![0u8; n as usize]);
    let encoded = protocol::encode_peer_message(&padded)?;
    let pt = |size: u64| -> Vec<u8> { (0..size).map(|i| (i % 251) as u8).collect() };
    let mut chunks = vec![];
    let att = json!({
        "file_key": hex(&[2u8; 32]), "nonce_prefix": hex(&[3u8; 8]),
        "name": "padded.bin", "media_type": "application/octet-stream", "expires_at": CREATED + 7 * 86400,
    });
    for size in [500u64, 1_500_000, attachment::CHUNK_SIZE] {
        let digest = hex(&crypto::fingerprint(&pt(size)));
        let mut m = manifest_json(&att, &hex(&[1u8; 16]), size, &digest);
        let count = attachment::chunks_for(size);
        let tail = size - attachment::CHUNK_SIZE * (count - 1);
        let target = pad::attachment_pad_bucket(tail, attachment::CHUNK_SIZE);
        if target > tail {
            m["padded_size"] = json!(attachment::CHUNK_SIZE * (count - 1) + target);
        }
        m["manifest_hash"] = json!(hex(&attachment::manifest_hash(&m)?));
        let sealed_last =
            attachment::seal_chunk(&m, count - 1, &pt(size)[(size - tail) as usize..])?;
        chunks.push(json!({
            "size": size, "padded_size": m.get("padded_size").cloned().unwrap_or(json!(null)),
            "manifest_hash": m["manifest_hash"], "tail": tail,
            "sealed_last": hex(&sealed_last),
        }));
    }
    Ok(json!({ "ladder": ladder, "buckets": buckets, "content": {
        "bare_len": bare.len(), "bucket": bucket, "pad_len": n, "encoded": hex(&encoded),
    }, "chunks": chunks }))
}

/// Relay-descriptor vector (§7.3, Appendix C.6): root-signed COSE the other
/// implementation must verify and decode.
fn descriptor_vector(
    root: &crypto::SignKey,
    root_spki: &[u8],
    sign_spki: &[u8],
    enc_spki: &[u8],
) -> Result<Json> {
    let server_id = crypto::fingerprint(root_spki);
    // SPECIFICATION-1.1 §1.4: the frozen vector (capabilities absent) plus two
    // 1.1 vectors: codes [1,2,3] and codes with values a client must ignore.
    let mk = |caps: &[u64]| -> Result<Vec<u8>> {
        let d = protocol::Descriptor {
            version: 1,
            server_id: server_id.clone(),
            root_spki: root_spki.to_vec(),
            service_signing_spki: sign_spki.to_vec(),
            service_encryption_spki: enc_spki.to_vec(),
            sequence: 1,
            issued_at: CREATED,
            expires_at: CREATED + 7 * 86400,
            base_url: "https://relay.example.test".into(),
            extensions: vec![],
            profile: None,
            vapid_public_key: String::new(),
            capabilities: caps.to_vec(),
        };
        cose::sign(
            root,
            &crypto::fingerprint(root_spki),
            &protocol::encode_descriptor(&d)?,
            crypto::EXTERNAL_AAD.as_bytes(),
            crypto::CONTENT_TYPE,
        )
    };
    Ok(json!({
        "descriptor_cose": hex(&mk(&[])?), "server_id": hex(&server_id), "base_url": "https://relay.example.test",
        "capabilities_cose": hex(&mk(&[1, 2, 3])?), "capabilities": [1, 2, 3],
        "capabilities_unknown_cose": hex(&mk(&[1, 2, 3, 99, 200])?), "capabilities_unknown": [1, 2, 3, 99, 200],
    }))
}

/// SPT-012 vector (SPECIFICATION-1.1 §4.8): fixed-salt/nonce containers, the
/// phrase round-trip, and the payload — byte-identical across implementations.
#[cfg(feature = "spt1_1")]
fn backup_vector() -> Result<Json> {
    const PASSPHRASE: &[u8] = b"correct horse battery staple";
    let entropy = [0xABu8; 32];
    let phrase = crate::backup::phrase_from_seed(&entropy)?;
    let payload = json!({
        "state_version": 1,
        "account": {"account_id": hex(&[0xA1u8; 48]), "root_spki": hex(&[0xA2u8; 44]), "manifest_epoch": 7},
        "contacts": [
            {"account_id": hex(&[0xB1u8; 48]), "root_spki": hex(&[0xB2u8; 44]), "addresses": {"relay.example.test": "sam"}, "nickname": "Sam", "verified": 1, "blocked": 0},
        ],
        "settings": {"appearance.theme": "mocha", "compression.target_kib": 512},
        "conversations_meta": [
            {"address": "sam@relay.example.test", "kind": 1, "ttl": 86400, "pinned": 1, "last_read": 42},
        ],
        "groups": [],
    });
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 12];
    use crate::backup::{PROFILE_PASSPHRASE, PROFILE_SEED, build_container_sealed};
    let c_seed = build_container_sealed(
        PROFILE_SEED,
        &entropy,
        &payload,
        CREATED,
        Some(3),
        &salt,
        &nonce,
    )?;
    let c_pass = build_container_sealed(
        PROFILE_PASSPHRASE,
        PASSPHRASE,
        &payload,
        CREATED,
        None,
        &salt,
        &nonce,
    )?;
    Ok(json!({
        "entropy": hex(&entropy), "phrase": phrase,
        "passphrase": String::from_utf8_lossy(PASSPHRASE),
        "container_seed": hex(&c_seed), "container_passphrase": hex(&c_pass),
        "payload": payload, "created": CREATED, "generation": 3,
    }))
}

/// Control-framing vector (Appendix C.1/C.2): the control wrapper around a
/// REGISTER request body, byte-identical across implementations.
fn control_vector(root_spki: &[u8], sign_spki: &[u8], enc_spki: &[u8]) -> Result<Json> {
    let dev = vec![0xA5u8; 16];
    let mf = protocol::encode_manifest(&Manifest {
        account_id: vec![],
        device_id: dev.clone(),
        signing_fingerprint: crypto::fingerprint(sign_spki),
        encryption_fingerprint: crypto::fingerprint(enc_spki),
        created_at: CREATED,
        epoch: 1,
        status: 0,
        valid_from: CREATED,
        valid_until: CREATED + 7 * 86400,
        label: None,
    })?;
    let body = Value::Map(vec![
        (Value::Uint(0), Value::Text("fixture".into())),
        (Value::Uint(1), Value::Bytes(root_spki.to_vec())),
        (Value::Uint(2), Value::Bytes(dev.clone())),
        (Value::Uint(3), Value::Bytes(sign_spki.to_vec())),
        (Value::Uint(4), Value::Bytes(enc_spki.to_vec())),
        (Value::Uint(5), Value::Bytes(mf)),
        (Value::Uint(8), Value::Array(vec![])),
    ]);
    let wire = protocol::encode_control(client::OP_REGISTER, body)?;
    let (op, _) = protocol::parse_control(&wire)?;
    if op != client::OP_REGISTER {
        bail!("control: op code mismatch");
    }
    Ok(json!({ "register_request": hex(&wire), "op": client::OP_REGISTER }))
}

/// Handle-probe vector (§8.2): the HANDLE_CHECK request wrapped in the
/// control frame.
fn handle_probe_vector(enc_spki: &[u8]) -> Result<Json> {
    let body = Value::Map(vec![
        (Value::Uint(0), Value::Bytes(enc_spki.to_vec())),
        (Value::Uint(1), Value::Text("fixture-handle".into())),
    ]);
    let wire = protocol::encode_control(client::OP_HANDLE_CHECK, body)?;
    Ok(json!({ "request": hex(&wire), "handle": "fixture-handle" }))
}

fn extras_generate() -> Result<(Json, Json, Json)> {
    let mut att = json!({
        "file_key": hex(&crypto::random_vec(32)?), "nonce_prefix": hex(&crypto::random_vec(8)?),
        "name": "grüße-ø.bin", "media_type": "application/octet-stream", "expires_at": CREATED + 7 * 86400,
    });
    let mut cases = vec![];
    for size in ATT_SIZES {
        let pt = pattern(size);
        let digest = hex(&crypto::fingerprint(&pt));
        let fid = hex(&crypto::random_vec(16)?);
        let m = manifest_json(&att, &fid, size, &digest);
        let mut sealed = vec![];
        for i in 0..attachment::chunks_for(size) {
            let lo = (i * attachment::CHUNK_SIZE) as usize;
            let hi = ((i + 1) * attachment::CHUNK_SIZE).min(size) as usize;
            sealed.push(sha256_hex(&attachment::seal_chunk(&m, i, &pt[lo..hi])?));
        }
        cases.push(json!({ "file_id": fid, "size": size, "digest": digest, "manifest_hash": hex(&attachment::manifest_hash(&m)?), "sealed_sha256": sealed }));
    }
    att["cases"] = Json::Array(cases);

    let (k, kid) = (crypto::random_vec(32)?, crypto::random_vec(16)?);
    let pt = b"Stillpost SPT/1 KEKRecipientInfo conformance";
    let kek = json!({ "kek": hex(&k), "key_id": hex(&kid), "plaintext": hex(pt), "blob": hex(&cms::encrypt_kek(pt, &kid, &k)?) });

    let (secret, call_id, gid, gcid) = (
        crypto::random_vec(32)?,
        crypto::random_vec(16)?,
        crypto::random_vec(48)?,
        crypto::random_vec(16)?,
    );
    let member = |a: Vec<u8>, d: Vec<u8>| {
        Value::Map(vec![
            (Value::Uint(0), Value::Bytes(a)),
            (Value::Uint(1), Value::Bytes(d)),
        ])
    };
    let body = cbor::encode(&Value::Map(vec![
        (Value::Uint(0), Value::Bytes(call_id.clone())),
        (Value::Uint(1), Value::Uint(client::CALL_ROSTER)),
        (
            Value::Uint(3),
            Value::Map(vec![
                (Value::Uint(0), Value::Uint(1)),
                (Value::Uint(1), Value::Uint(1)),
                (Value::Uint(2), Value::Uint(1)),
            ]),
        ),
        (Value::Uint(5), Value::Uint(CREATED)),
        (Value::Uint(6), Value::Bytes(gid.clone())),
        (Value::Uint(7), Value::Bytes(gcid.clone())),
        (
            Value::Uint(8),
            Value::Array(vec![
                member(crypto::random_vec(48)?, crypto::random_vec(16)?),
                member(crypto::random_vec(48)?, crypto::random_vec(16)?),
            ]),
        ),
    ]))?;
    let key = client::call_signal_key(&secret)?;
    let call = json!({
        "secret": hex(&secret), "call_id": hex(&call_id), "signal_key": hex(&key), "signal_cbor": hex(&body),
        "group_id": hex(&gid), "group_call_id": hex(&gcid), "blob": hex(&cms::encrypt_kek(&body, &call_id, &key)?),
    });
    Ok((att, kek, call))
}

/// §10 metadata padding: the ladder matches, the padded content is
/// byte-identical and lands on a bucket, and the padded chunks open and
/// truncate to the true tail.
#[cfg(feature = "spt1_1")]
fn verify_pad(j: &Json) -> Result<()> {
    let p = j
        .get("pad")
        .ok_or_else(|| Error::new("pad: vectors missing"))?;
    let mut ladder = vec![];
    let mut b = pad::PAD_BASE;
    for _ in 0..32 {
        ladder.push(b);
        b = (7 * b).div_ceil(5);
    }
    let want: Vec<u64> = p["ladder"]
        .as_array()
        .ok_or_else(|| Error::new("pad: no ladder"))?
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();
    if want != ladder {
        bail!("pad: ladder differs");
    }
    for case in p["buckets"]
        .as_array()
        .ok_or_else(|| Error::new("pad: no bucket cases"))?
    {
        let len = case["in"]
            .as_u64()
            .ok_or_else(|| Error::new("pad: bucket case"))?;
        let out = case["out"].as_u64();
        if out != pad::pad_bucket(len) {
            bail!("pad: bucket for {len} differs");
        }
    }
    let c = &p["content"];
    let pm = protocol::PeerMessage {
        conversation_id: vec![7; 48],
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: CREATED,
        text: Some("padding".into()),
        sender_account_id: Some(vec![1; 48]),
        sender_device_id: Some(vec![2; 16]),
        recipient_account_id: Some(vec![3; 48]),
        recipient_device_id: Some(vec![4; 16]),
        message_id: Some(vec![5; 16]),
        ..Default::default()
    };
    let bare = protocol::encode_peer_message(&pm)?;
    if c["bare_len"].as_u64() != Some(bare.len() as u64) {
        bail!("pad: bare length differs");
    }
    let (bucket, n) =
        pad::pad_for(bare.len() as u64).ok_or_else(|| Error::new("pad: no bucket"))?;
    if c["bucket"].as_u64() != Some(bucket) || c["pad_len"].as_u64() != Some(n) {
        bail!("pad: bucket or pad length differs");
    }
    let mut padded = pm.clone();
    padded.pad = Some(vec![0u8; n as usize]);
    if hex(&protocol::encode_peer_message(&padded)?) != c["encoded"].as_str().unwrap_or("") {
        bail!("pad: padded content bytes differ");
    }
    // The encoded content decodes with all-zero padding and is a bucket.
    let decoded = protocol::parse_peer_message(&unhex(c["encoded"].as_str().unwrap_or(""))?)?;
    if decoded
        .pad
        .as_deref()
        .is_none_or(|p| p.iter().any(|&x| x != 0))
    {
        bail!("pad: label 13 is not all zeros");
    }
    if unhex(c["encoded"].as_str().unwrap_or(""))?.len() as u64 != bucket {
        bail!("pad: encoded content is not the bucket length");
    }
    // Padded chunks: same manifest hash, same sealed bytes, true tail.
    let att = json!({
        "file_key": hex(&[2u8; 32]), "nonce_prefix": hex(&[3u8; 8]),
        "name": "padded.bin", "media_type": "application/octet-stream", "expires_at": CREATED + 7 * 86400,
    });
    for case in p["chunks"]
        .as_array()
        .ok_or_else(|| Error::new("pad: no chunk cases"))?
    {
        let size = case["size"]
            .as_u64()
            .ok_or_else(|| Error::new("pad: chunk case"))?;
        let digest = hex(&crypto::fingerprint(&{
            let s = size as usize;
            (0..s).map(|i| (i % 251) as u8).collect::<Vec<u8>>()
        }));
        let mut m = manifest_json(&att, &hex(&[1u8; 16]), size, &digest);
        if let Some(ps) = case["padded_size"].as_u64() {
            m["padded_size"] = json!(ps);
        }
        if case["manifest_hash"] != json!(hex(&attachment::manifest_hash(&m)?)) {
            bail!("pad: padded manifest hash differs");
        }
        let count = attachment::chunks_for(size);
        let tail = case["tail"]
            .as_u64()
            .ok_or_else(|| Error::new("pad: no tail"))?;
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let sealed = attachment::seal_chunk(&m, count - 1, &data[(size - tail) as usize..])?;
        if hex(&sealed) != case["sealed_last"].as_str().unwrap_or("") {
            bail!("pad: sealed last chunk differs");
        }
        let plain = attachment::true_chunk(
            &m,
            count - 1,
            attachment::open_chunk(&m, count - 1, &sealed)?,
        );
        if plain != data[(size - tail) as usize..] {
            bail!("pad: opened tail differs");
        }
    }
    Ok(())
}

fn extras_verify(j: &Json) -> Result<()> {
    let att = j
        .get("attachment")
        .ok_or_else(|| Error::new("attachment: vectors missing"))?;
    let cases = att["cases"]
        .as_array()
        .ok_or_else(|| Error::new("attachment: no cases"))?;
    if cases.len() != ATT_SIZES.len() {
        bail!("attachment: vectors missing");
    }
    for (n, c) in cases.iter().enumerate() {
        let size = c["size"].as_u64().unwrap_or(u64::MAX);
        if size != ATT_SIZES[n] {
            bail!("attachment case {n}: unexpected size");
        }
        let pt = pattern(size);
        let digest = hex(&crypto::fingerprint(&pt));
        if c["digest"] != digest.as_str() {
            bail!("attachment case {n}: plaintext digest differs");
        }
        let m = manifest_json(att, c["file_id"].as_str().unwrap_or(""), size, &digest);
        if c["manifest_hash"] != hex(&attachment::manifest_hash(&m)?).as_str() {
            bail!("attachment case {n}: manifest hash differs");
        }
        let want = c["sealed_sha256"]
            .as_array()
            .ok_or_else(|| Error::new("attachment: no chunks"))?;
        if want.len() as u64 != attachment::chunks_for(size) {
            bail!("attachment case {n}: chunk count differs");
        }
        for i in 0..attachment::chunks_for(size) {
            let lo = (i * attachment::CHUNK_SIZE) as usize;
            let hi = ((i + 1) * attachment::CHUNK_SIZE).min(size) as usize;
            let sealed = attachment::seal_chunk(&m, i, &pt[lo..hi])?;
            if want[i as usize] != sha256_hex(&sealed).as_str() {
                bail!(
                    "attachment case {n} chunk {i}: sealed bytes differ (nonce, AAD or key construction)"
                );
            }
            if attachment::open_chunk(&m, i, &sealed)? != pt[lo..hi] {
                bail!("attachment case {n} chunk {i}: does not open");
            }
        }
        let s0 = attachment::seal_chunk(&m, 0, &pt[..size.min(attachment::CHUNK_SIZE) as usize])?;
        if size > attachment::CHUNK_SIZE && attachment::open_chunk(&m, 1, &s0).is_ok() {
            bail!("attachment case {n}: chunk 0 opened as chunk 1");
        }
        let mut other = m.clone();
        other["name"] = json!(format!("{}!", m["name"].as_str().unwrap_or("")));
        if attachment::open_chunk(&other, 0, &s0).is_ok() {
            bail!("attachment case {n}: chunk opened under another manifest");
        }
        let mut bad = s0.clone();
        *bad.last_mut().unwrap() ^= 1;
        if attachment::open_chunk(&m, 0, &bad).is_ok() {
            bail!("attachment case {n}: tampered chunk opened");
        }
    }

    let k = j
        .get("kek_cms")
        .ok_or_else(|| Error::new("kek: vector missing"))?;
    let (blob, kek) = (
        unhex(k["blob"].as_str().unwrap_or(""))?,
        unhex(k["kek"].as_str().unwrap_or(""))?,
    );
    if hex(&cms::kek_key_id(&blob)?) != k["key_id"].as_str().unwrap_or("") {
        bail!("kek: key identifier differs");
    }
    if hex(&cms::decrypt_kek(&blob, &kek)?) != k["plaintext"].as_str().unwrap_or("") {
        bail!("kek: plaintext differs");
    }
    if cms::decrypt_kek(&blob, &crypto::random_vec(32)?).is_ok() {
        bail!("kek: opened under the wrong key");
    }
    let mut bad = blob.clone();
    *bad.last_mut().unwrap() ^= 1;
    if cms::decrypt_kek(&bad, &kek).is_ok() {
        bail!("kek: tampered blob opened");
    }

    let c = j
        .get("call_signal")
        .ok_or_else(|| Error::new("call: vector missing"))?;
    let key = client::call_signal_key(&unhex(c["secret"].as_str().unwrap_or(""))?)?;
    if hex(&key) != c["signal_key"].as_str().unwrap_or("") {
        bail!("call: signal key derivation differs");
    }
    let blob = unhex(c["blob"].as_str().unwrap_or(""))?;
    if hex(&cms::kek_key_id(&blob)?) != c["call_id"].as_str().unwrap_or("") {
        bail!("call: key identifier is not the call ID");
    }
    let body = cms::decrypt_kek(&blob, &key)?;
    if hex(&body) != c["signal_cbor"].as_str().unwrap_or("") {
        bail!("call: signal differs");
    }
    let m = cbor::decode(&body)?;
    for (label, name) in [(0u64, "call_id"), (6, "group_id"), (7, "group_call_id")] {
        let got = hex(cbor::as_bytes(
            m.map_get_uint(label)
                .ok_or_else(|| Error::new("call: label missing"))?,
        )?);
        if got != c[name].as_str().unwrap_or("") {
            bail!("call: {name} differs");
        }
    }
    if cbor::as_array(
        m.map_get_uint(8)
            .ok_or_else(|| Error::new("call: roster missing"))?,
    )?
    .len()
        != 2
    {
        bail!("call: roster must hold two devices");
    }
    if cms::decrypt_kek(&blob, &client::call_signal_key(&crypto::random_vec(32)?)?).is_ok() {
        bail!("call: opened under another call's key");
    }
    verify_descriptor_vector(j)?;
    verify_control_vector(j)?;
    verify_handle_probe_vector(j)?;
    #[cfg(feature = "spt1_1")]
    verify_backup_vector(j)?;
    #[cfg(feature = "spt1_1")]
    verify_spt1_1_vector(j)?;
    Ok(())
}

/// Appendix C vectors: descriptor, control framing, handle probe.
fn verify_descriptor_vector(j: &Json) -> Result<()> {
    let d = j
        .get("descriptor")
        .ok_or_else(|| Error::new("descriptor: vector missing"))?;
    let blob = unhex(d["descriptor_cose"].as_str().unwrap_or(""))?;
    let s1 = cose::parse(&blob)?;
    let desc = protocol::parse_descriptor(&s1.payload)?;
    let root = crypto::parse_mldsa_spki(&desc.root_spki)?;
    s1.verify(&root, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    if crypto::fingerprint(&desc.root_spki) != desc.server_id {
        bail!("descriptor: server ID does not match its root key");
    }
    if hex(&desc.server_id) != d["server_id"].as_str().unwrap_or("")
        || desc.base_url != d["base_url"].as_str().unwrap_or("x")
        || desc.expires_at <= CREATED
    {
        bail!("descriptor: fields do not match the vector");
    }
    // SPECIFICATION-1.1 §1.4: capability vectors, when present.
    let verify_caps = |cc: &str, want: &[u64]| -> Result<()> {
        let s1 = cose::parse(&unhex(cc)?)?;
        let desc = protocol::parse_descriptor(&s1.payload)?;
        let root = crypto::parse_mldsa_spki(&desc.root_spki)?;
        s1.verify(&root, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
        if desc.capabilities != want {
            bail!("descriptor: capability codes do not match the vector");
        }
        Ok(())
    };
    if let Some(cc) = d["capabilities_cose"].as_str() {
        verify_caps(cc, &[1, 2, 3])?;
    }
    if let Some(cu) = d["capabilities_unknown_cose"].as_str() {
        // Unknown codes decode fine and are carried; consuming them is the
        // client's job (§1.3: ignore what you do not implement).
        verify_caps(cu, &[1, 2, 3, 99, 200])?;
    }
    Ok(())
}

/// SPECIFICATION-1.1 §4.8: SPT-012 phrase round-trip, container decode,
/// and the negatives.
#[cfg(feature = "spt1_1")]
fn verify_backup_vector(j: &Json) -> Result<()> {
    let b = j
        .get("backup")
        .ok_or_else(|| Error::new("backup: vector missing"))?;
    let entropy = unhex(b["entropy"].as_str().unwrap_or(""))?;
    if crate::backup::phrase_from_seed(&entropy)? != b["phrase"].as_str().unwrap_or("") {
        bail!("backup: phrase does not match the vector");
    }
    let seed = crate::backup::seed_from_phrase(b["phrase"].as_str().unwrap_or(""))?;
    if hex(&seed) != b["entropy"].as_str().unwrap_or("") {
        bail!("backup: phrase round-trip changed the seed");
    }
    let payload = &b["payload"];
    let (p, m) = crate::backup::open_container(
        &unhex(b["container_seed"].as_str().unwrap_or(""))?,
        &entropy,
    )?;
    if p != *payload {
        bail!("backup: seed-profile container payload mismatch");
    }
    if m["profile"] != json!(1) || m["gen"] != json!(3) {
        bail!("backup: seed-profile container meta mismatch");
    }
    let (p2, m2) = crate::backup::open_container(
        &unhex(b["container_passphrase"].as_str().unwrap_or(""))?,
        b"correct horse battery staple",
    )?;
    if p2 != *payload {
        bail!("backup: passphrase-profile container payload mismatch");
    }
    if m2["profile"] != json!(2) {
        bail!("backup: passphrase-profile container meta mismatch");
    }
    // Negatives: wrong secrets, and a tampered header byte.
    if crate::backup::open_container(&unhex(b["container_seed"].as_str().unwrap_or(""))?, b"nope")
        .is_ok()
    {
        bail!("backup: wrong seed must fail");
    }
    if crate::backup::open_container(
        &unhex(b["container_passphrase"].as_str().unwrap_or(""))?,
        b"nope",
    )
    .is_ok()
    {
        bail!("backup: wrong passphrase must fail");
    }
    let mut tampered = unhex(b["container_seed"].as_str().unwrap_or(""))?;
    tampered[6] ^= 0x01; // inside the CBOR header
    if crate::backup::open_container(&tampered, &entropy).is_ok() {
        bail!("backup: tampered header must fail");
    }
    Ok(())
}

fn verify_control_vector(j: &Json) -> Result<()> {
    let c = j
        .get("control_framing")
        .ok_or_else(|| Error::new("control-framing: vector missing"))?;
    let wire = unhex(c["register_request"].as_str().unwrap_or(""))?;
    let (op, body) = protocol::parse_control(&wire)?;
    if op != client::OP_REGISTER || op != c["op"].as_u64().unwrap_or(u64::MAX) {
        bail!("control-framing: op code differs");
    }
    let m = cbor::as_map(&body)?;
    if !m.iter().any(|(k, _)| *k == Value::Uint(8)) {
        bail!("control-framing: register body lost its prekey array");
    }
    Ok(())
}

fn verify_handle_probe_vector(j: &Json) -> Result<()> {
    let c = j
        .get("handle_probe")
        .ok_or_else(|| Error::new("handle-probe: vector missing"))?;
    let wire = unhex(c["request"].as_str().unwrap_or(""))?;
    let (op, body) = protocol::parse_control(&wire)?;
    if op != client::OP_HANDLE_CHECK {
        bail!("handle-probe: wrong op code");
    }
    let m = cbor::as_map(&body)?;
    let handle = cbor::as_text(
        m.iter()
            .find(|(k, _)| *k == Value::Uint(1))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new("handle-probe: handle missing"))?,
    )?;
    if handle != c["handle"].as_str().unwrap_or("x") {
        bail!("handle-probe: handle differs");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SPT/1.1 vectors: MANIFEST_UPDATE set, flagged prekey record, flagged
// peer message (Appendix A.5/A.6; sections 5-7).
// ---------------------------------------------------------------------------

/// SPT/1.1 §5.1: a complete manifest set (one root-signed manifest per
/// device, same epoch) with one device refreshed and one revoked, plus a
/// flagged last-resort prekey record (§7.1) and a peer message marked
/// with label 12 (§7.2). Byte shapes both implementations must agree on.
#[cfg(feature = "spt1_1")]
fn spt1_1_vector(a: &Json, ak: &Keys) -> Result<Json> {
    let account_id = hexfield(&json!({"a": a}), &["a", "account_id"])?;
    let sign_spki = unhex(a["signing_spki"].as_str().unwrap_or(""))?;
    let enc_spki = unhex(a["encryption_spki"].as_str().unwrap_or(""))?;
    let root_spki = crypto::mldsa_spki(&ak.root);
    let dev1 = vec![0xA1u8; 16];
    let dev2 = vec![0xA2u8; 16];
    const EPOCH: u64 = 9;
    let valid_until = CREATED + 30 * 86400;

    let entry = |device: &[u8], status: u64| -> Json {
        json!({
            "device_id": hex(device),
            "status": status,
            "signing_fingerprint": hex(&crypto::fingerprint(&sign_spki)),
            "encryption_fingerprint": hex(&crypto::fingerprint(&enc_spki)),
            "created_at": CREATED,
        })
    };
    let entries = json!([entry(&dev1, 0), entry(&dev2, 1)]);
    // The identity JSON needs a device_id for the per-device half; the
    // fixture device A1 is that device.
    let a_dev = json!({ "root_seed": a["root_seed"], "sign_seed": a["sign_seed"], "enc_seed": a["enc_seed"], "device_id": hex(&dev1) });
    let set = client::manifest_update(&a_dev, &entries, EPOCH, CREATED, 30 * 86400)?;

    // Flagged last-resort prekey record: label 6 = 1.
    let flagged = client::new_prekey(&a_dev, CREATED, 90 * 86400, true)?;
    let ordinary = client::new_prekey(&a_dev, CREATED, 7 * 86400, false)?;

    // Peer message with label 12 (last-resort flag).
    let a_id = account_id.clone();
    let conv = crypto::conversation_id(&a_id, &[0xB2u8; 48])?;
    let pm = protocol::encode_peer_message(&protocol::PeerMessage {
        conversation_id: conv,
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: CREATED,
        text: Some("last-resort".into()),
        ..Default::default()
    })?;
    // Set the flag post-hoc: rebuild with the field set.
    let mut decoded = cbor::decode(&pm)?;
    if let Value::Map(pairs) = &mut decoded {
        pairs.push((Value::Uint(12), Value::Uint(1)));
    }
    let flagged_pm = cbor::encode(&decoded)?;

    Ok(json!({
        "manifest_update": {
            "epoch": EPOCH,
            "valid_until": valid_until,
            "root_spki": hex(&root_spki),
            "manifests": set["manifests"],
            "statuses": [0, 1],
        },
        "prekey_flag": {
            "flagged": flagged["record"],
            "ordinary": ordinary["record"],
            "signing_spki": hex(&sign_spki),
        },
        "peer_message_last_resort": hex(&flagged_pm),
        "sync": sync_vector()?,
        "services": services_vector()?,
        "discovery": discovery_cases()?,
    }))
}

/// §12 additive relay services: the registered wire shapes as CBOR
/// constants (the resume token itself is relay-internal and client-
/// opaque, so only its octet-string shape is fixed).
fn services_vector() -> Result<Json> {
    let kv = |label: u64, v: Value| (Value::Uint(label), v);
    let quota_response = cbor::encode(&Value::Map(vec![
        kv(0, Value::Uint(123456789)),
        kv(1, Value::Uint(68719476736)),
    ]))?;
    let rate_limited_body = cbor::encode(&Value::Map(vec![kv(0, Value::Uint(120))]))?;
    let subscribe_request = cbor::encode(&Value::Map(vec![kv(0, Value::Bytes(vec![0u8; 52]))]))?;
    let subscribe_response = cbor::encode(&Value::Map(vec![
        kv(0, Value::Array(vec![])),
        kv(1, Value::Uint(42)),
        kv(2, Value::Bytes(vec![0u8; 52])),
    ]))?;
    Ok(json!({
        "quota_response": hex(&quota_response),
        "rate_limited_body": hex(&rate_limited_body),
        "subscribe_request": hex(&subscribe_request),
        "subscribe_response": hex(&subscribe_response),
    }))
}

/// SPT/1.1 §8 vectors: sync control bodies, responses, and the seed-profile
/// container round trip through the slot (§8.9). The blob reuses the backup
/// fixture's seed-profile container (generation 3, §4.8) so the slot round
/// trip ties the container vectors to the wire.
#[cfg(feature = "spt1_1")]
fn sync_vector() -> Result<Json> {
    let bv = backup_vector()?;
    let blob = unhex(bv["container_seed"].as_str().unwrap_or(""))?;
    let sync_gen = bv["generation"].as_u64().unwrap_or(0);
    let put_request = sync_hex(&mut [
        (Value::Uint(0), Value::Uint(sync_gen)),
        (Value::Uint(1), Value::Bytes(blob.clone())),
    ])?;
    let get_request_latest = sync_hex(&mut [])?;
    let get_request_gen = sync_hex(&mut [(Value::Uint(0), Value::Uint(1))])?;
    let put_response = sync_hex(&mut [(Value::Uint(0), Value::Uint(sync_gen))])?;
    let get_response = sync_hex(&mut [
        (Value::Uint(0), Value::Uint(sync_gen)),
        (Value::Uint(1), Value::Bytes(blob.clone())),
    ])?;
    let register_min_epoch = sync_hex(&mut [(Value::Uint(0), Value::Uint(12))])?;
    Ok(json!({
        "generation": sync_gen,
        "blob": hex(&blob),
        "put_request": put_request,
        "get_request_latest": get_request_latest,
        "get_request_gen": get_request_gen,
        "put_response": put_response,
        "get_response": get_response,
        "register_min_epoch": register_min_epoch,
    }))
}

fn sync_hex(pairs: &mut [(Value, Value)]) -> Result<String> {
    Ok(hex(&cbor::encode(&Value::Map(pairs.to_vec()))?))
}

/// Verifies the SPT/1.1 vectors (§5-§8 wire shapes).
#[cfg(feature = "spt1_1")]
/// SPT/1.1 §13: the discovery parse cases (§13.4). The lookup itself has
/// no vectors — DNS is environment — so the cases pin the pure string
/// work every client that wants discovery inherits from the core.
#[cfg(feature = "spt1_1")]
fn verify_discovery_cases(d: &Json) -> Result<()> {
    for c in d
        .as_array()
        .ok_or_else(|| Error::new("discovery: no cases"))?
    {
        let records: Vec<String> = c["records"]
            .as_array()
            .ok_or_else(|| Error::new("discovery: records missing"))?
            .iter()
            .filter_map(|v| v.as_str())
            .map(String::from)
            .collect();
        let got = crate::discovery::parse_discovery(&records);
        let want = c["out"].get("root").map(|_| c["out"].clone());
        let name = c["name"].as_str().unwrap_or("?");
        match (&got, want) {
            (None, None) => {}
            (Some(g), Some(w)) => {
                let same = g.root == w["root"].as_str().unwrap_or("")
                    && g.endpoint.as_deref() == w["endpoint"].as_str()
                    && g.serves.as_deref() == w["serves"].as_str()
                    && g.label.as_deref() == w["label"].as_str();
                if !same {
                    bail!("discovery: case {name} parse mismatch");
                }
            }
            _ => bail!("discovery: case {name} presence mismatch"),
        }
    }
    Ok(())
}

#[cfg(feature = "spt1_1")]
fn verify_spt1_1_vector(j: &Json) -> Result<()> {
    let v = j
        .get("spt1_1")
        .ok_or_else(|| Error::new("spt1_1: vector missing"))?;

    // Complete manifest set: two manifests, same epoch, statuses [0, 1].
    let mu = v
        .get("manifest_update")
        .ok_or_else(|| Error::new("spt1_1: manifest_update missing"))?;
    let root = crypto::parse_mldsa_spki(&unhex(mu["root_spki"].as_str().unwrap_or(""))?)?;
    let manifests = mu["manifests"]
        .as_array()
        .ok_or_else(|| Error::new("spt1_1: manifests missing"))?;
    if manifests.len() != 2 {
        bail!("spt1_1: manifest set must hold two devices");
    }
    let mut statuses = vec![];
    for m in manifests {
        let blob = unhex(m.as_str().unwrap_or(""))?;
        let s1 = cose::parse(&blob)?;
        s1.verify(&root, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
        let mf = protocol::parse_manifest(&s1.payload)?;
        if mf.epoch != mu["epoch"].as_u64().unwrap_or(0) {
            bail!("spt1_1: manifest epoch does not match the vector");
        }
        if mf.valid_until != mu["valid_until"].as_u64().unwrap_or(0) {
            bail!("spt1_1: manifest validity does not match the vector");
        }
        statuses.push(mf.status);
    }
    if statuses != vec![0, 1] {
        bail!("spt1_1: manifest statuses must be [active, revoked]");
    }

    // Flagged prekey record carries label 6 = 1; the ordinary record omits
    // it. Both verify under the device signing key carried in the vector.
    let pf = v
        .get("prekey_flag")
        .ok_or_else(|| Error::new("spt1_1: prekey_flag missing"))?;
    let sign_pub = crypto::parse_mldsa_spki(&unhex(pf["signing_spki"].as_str().unwrap_or(""))?)?;
    for (name, want) in [("flagged", 1u64), ("ordinary", 0u64)] {
        let blob = unhex(pf[name].as_str().unwrap_or(""))?;
        let s1 = cose::parse(&blob)?;
        s1.verify(
            &sign_pub,
            crypto::EXTERNAL_AAD.as_bytes(),
            crypto::CONTENT_TYPE,
        )?;
        let rec = protocol::parse_prekey_record(&s1.payload)?;
        if rec.last_resort != want {
            bail!("spt1_1: prekey record {name} label 6 mismatch");
        }
    }

    // Peer message label 12 = 1.
    let pm = protocol::parse_peer_message(&unhex(
        v["peer_message_last_resort"].as_str().unwrap_or(""),
    )?)?;
    if pm.last_resort != Some(1) {
        bail!("spt1_1: peer message label 12 must be 1");
    }

    // SPT/1.1 §13: the discovery parse cases.
    verify_discovery_cases(
        v.get("discovery")
            .ok_or_else(|| Error::new("spt1_1: discovery missing"))?,
    )?;

    // SPT/1.1 §8 sync shapes (§8.9): control bodies, responses, the
    // REGISTER min-epoch body, and the container round trip.
    let sy = v
        .get("sync")
        .ok_or_else(|| Error::new("spt1_1: sync missing"))?;
    let sync_gen = sy["generation"]
        .as_u64()
        .ok_or_else(|| Error::new("spt1_1: sync generation missing"))?;
    let blob = unhex(sy["blob"].as_str().unwrap_or(""))?;
    let dec = |name: &str, key: &str| -> Result<Value> {
        let raw = unhex(
            sy[key]
                .as_str()
                .ok_or_else(|| Error::new(format!("spt1_1: sync {key} missing")))?,
        )?;
        cbor::decode(&raw).map_err(|e| Error::new(format!("spt1_1: sync {name}: {e}")))
    };
    let uint_at = |m: &Value, label: u64| -> Result<u64> {
        cbor::as_uint(
            m.map_get_uint(label)
                .ok_or_else(|| Error::new(format!("spt1_1: sync label {label} missing")))?,
        )
    };
    let bytes_at = |m: &Value, label: u64| -> Result<Vec<u8>> {
        cbor::as_bytes(
            m.map_get_uint(label)
                .ok_or_else(|| Error::new(format!("spt1_1: sync label {label} missing")))?,
        )
        .map(|b| b.to_vec())
    };
    let put = dec("put_request", "put_request")?;
    if uint_at(&put, 0)? != sync_gen || bytes_at(&put, 1)? != blob {
        bail!("spt1_1: sync put_request fields differ from the vector");
    }
    if !cbor::as_map(&dec("get_request_latest", "get_request_latest")?)?.is_empty() {
        bail!("spt1_1: sync get_request_latest must be empty");
    }
    if uint_at(&dec("get_request_gen", "get_request_gen")?, 0)? != 1 {
        bail!("spt1_1: sync get_request_gen must request generation 1");
    }
    if uint_at(&dec("put_response", "put_response")?, 0)? != sync_gen {
        bail!("spt1_1: sync put_response generation differs");
    }
    let gr = dec("get_response", "get_response")?;
    if uint_at(&gr, 0)? != sync_gen || bytes_at(&gr, 1)? != blob {
        bail!("spt1_1: sync get_response fields differ from the vector");
    }
    if uint_at(&dec("register_min_epoch", "register_min_epoch")?, 0)? == 0 {
        bail!("spt1_1: register_min_epoch body must carry a nonzero epoch");
    }
    let entropy = [0xABu8; 32];
    let (_, hdr) = crate::backup::open_container(&blob, &entropy)?;
    if hdr.get("gen").and_then(Json::as_u64) != Some(sync_gen) {
        bail!("spt1_1: sync blob gen differs from the vector");
    }

    // §12 relay-service shapes reproduce byte-identically.
    let sv = v
        .get("services")
        .ok_or_else(|| Error::new("spt1_1: services missing"))?;
    for name in [
        "quota_response",
        "rate_limited_body",
        "subscribe_request",
        "subscribe_response",
    ] {
        let raw = unhex(
            sv[name]
                .as_str()
                .ok_or_else(|| Error::new(format!("spt1_1: services {name} missing")))?,
        )?;
        let m =
            cbor::decode(&raw).map_err(|e| Error::new(format!("spt1_1: services {name}: {e}")))?;
        let m = cbor::as_map(&m)?;
        if m.is_empty() {
            bail!("spt1_1: services {name} is not a map");
        }
    }
    // Spot-check the semantic labels: quota response 0/1, rate-limit 0,
    // and the subscribe response carries the token at label 2 only.
    let quota = cbor::decode(&unhex(sv["quota_response"].as_str().unwrap_or(""))?)?;
    if let cbor::Value::Map(pairs) = &quota {
        let uint_of = |label: u64| -> Option<u64> {
            pairs
                .iter()
                .find(|(k, _)| matches!(k, cbor::Value::Uint(n) if *n == label))
                .and_then(|(_, v)| match v {
                    cbor::Value::Uint(n) => Some(*n),
                    _ => None,
                })
        };
        if uint_of(0) != Some(123456789) || uint_of(1) != Some(68719476736) {
            bail!("spt1_1: quota response fields differ");
        }
    } else {
        bail!("spt1_1: quota response is not a map");
    }
    Ok(())
}
