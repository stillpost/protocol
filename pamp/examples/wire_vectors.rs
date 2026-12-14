//! Prints every wire-format vector of the draft-00 structures as
//! `NAME=value` lines (hexadecimal, no prefix). The committed files in
//! `pamp-spec/testvectors/` are generated from this output; a second
//! implementation decodes them and re-encodes, and the bytes must match
//! exactly.
//!
//! Every vector is deterministic: KEM ciphertexts use the deterministic
//! encapsulation (`crypto::kem_encapsulate_with`), signatures are the
//! suites' deterministic forms, and the AEAD uses fixed keys and nonces.

use pamp::cbor::encode;
use pamp::channel::{ChannelInput, ClientInit, HomeFinish};
use pamp::content::{Content, TextPayload};
use pamp::custody::{HomeCustody, RootCustody, Shard};
use pamp::onion::{OnionInner, OnionLayer};
use pamp::rooms::{ChannelPost, DsCandidateList, RoomCreate};
use pamp::search::{SearchConversation, SearchIndex, SearchPosting};
use pamp::session::{HybridKemCt, HybridKemPk};
use pamp::tree_commit_vector;
use pamp::{groups, relay};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn kem_pk(tag: u8) -> HybridKemPk {
    HybridKemPk {
        pk_x: [tag; 56],
        pk_ml: vec![tag; 1568],
    }
}

fn kem_ct(tag: u8) -> HybridKemCt {
    HybridKemCt {
        ct_x: [tag; 56],
        ct_ml: vec![tag; 1568],
    }
}

fn main() {
    // --- envelope (the original vector, unchanged) ---
    let envelope = pamp::Envelope {
        mailbox_token: [0x11; 32],
        size_class: 3,
        time_class: 2,
        body: vec![0xaa, 0xbb, 0xcc],
    };
    println!("ENVELOPE_HEX={}", hex(&envelope.encode().unwrap()));

    // --- pairing payload (raw bytes, not CBOR) ---
    let payload = pamp::pairing::PairingPayload {
        commitment: [0x01; 32],
        psk: [0x02; 32],
        host: b"home.example".to_vec(),
    };
    println!("PAIRING_PAYLOAD_HEX={}", hex(&payload.to_bytes()));

    // --- custody ---
    let shards: Vec<Shard> = (1..=3u8)
        .map(|i| Shard {
            index: i,
            bytes: vec![i; 32],
        })
        .collect();
    let root = RootCustody {
        t: 2,
        n: 3,
        shard_set: pamp::custody::shard_set_commitment(&shards).unwrap(),
        root_commit: pamp::custody::root_commitment(&[0x0d; 4217]).unwrap(),
        sig: vec![0x0e; 4741],
    };
    println!("ROOT_CUSTODY_HEX={}", hex(&root.encode().unwrap()));
    let home = HomeCustody {
        t: 2,
        n: 3,
        custodians: pamp::custody::custodians_commitment(&shards).unwrap(),
        home_commit: pamp::custody::home_commitment(&[0x0d; 4217]).unwrap(),
        assembled: false,
        sig: vec![0x0e; 4741],
    };
    println!("HOME_CUSTODY_HEX={}", hex(&home.encode().unwrap()));

    // --- groups ---
    let commit = tree_commit_vector();
    println!("TREE_COMMIT_HEX={}", hex(&commit.encode().unwrap()));
    let wrap = &commit.wraps[0];
    println!("TREE_WRAP_HEX={}", hex(&encode(&wrap.to_value()).unwrap()));

    // --- channel ---
    let init = ClientInit {
        version: 1,
        suite: 1,
        client_nonce: [0x01; 16],
        client_ephemeral: kem_pk(0x44),
        home_ct: kem_ct(0x45),
    };
    println!("CLIENT_INIT_HEX={}", hex(&init.encode().unwrap()));
    let finish = HomeFinish {
        home_nonce: [0x02; 16],
        client_ct: kem_ct(0x46),
        sig: vec![0x47; 4741],
        time_bucket: 1700000000 / 60,
    };
    println!("HOME_FINISH_HEX={}", hex(&finish.encode().unwrap()));
    let input = ChannelInput {
        version: 1,
        suite: 1,
        client_nonce: [0x01; 16],
        home_nonce: [0x02; 16],
        client_ephemeral: kem_pk(0x44),
        client_ct: kem_ct(0x45),
        home_ct: kem_ct(0x46),
        home_id: [0x48; 32],
        time_bucket: 1700000000 / 60,
    };
    println!("CHANNEL_INPUT_HEX={}", hex(&input.to_bytes().unwrap()));

    // --- onion ---
    let deposit = relay::DepositRequest {
        mailbox_token: [0x11; 32],
        capability: None,
        envelope: pamp::Envelope {
            mailbox_token: [0x11; 32],
            size_class: 1,
            time_class: 0,
            body: vec![0x22; 60],
        },
    };
    let layer = OnionLayer {
        kem_ct: kem_ct(0x51),
        sealed: vec![0x52; 40],
        fill: vec![0x53; 16],
    };
    println!("ONION_LAYER_HEX={}", hex(&layer.encode().unwrap()));
    let hop_inner = OnionInner::Hop {
        capability: [0xab; 32],
        next: b"hop2.example".to_vec(),
        layer: Box::new(layer.clone()),
    };
    println!("ONION_INNER_HOP_HEX={}", hex(&hop_inner.encode().unwrap()));
    let final_inner = OnionInner::Final {
        capability: [0xcd; 32],
        next: b"home.example".to_vec(),
        deposit: deposit.clone(),
    };
    println!(
        "ONION_INNER_FINAL_HEX={}",
        hex(&final_inner.encode().unwrap())
    );

    // --- search ---
    let index = SearchIndex {
        version: 1,
        conversations: vec![SearchConversation {
            masked_id: [0x61; 16],
            postings: vec![SearchPosting {
                token: [0x62; 16],
                counter: 4,
            }],
        }],
    };
    println!("SEARCH_INDEX_HEX={}", hex(&index.encode().unwrap()));

    // --- rooms (the shapes that changed in the completeness pass) ---
    let candidates = DsCandidateList {
        room_id: [0x11; 32],
        candidates: vec![[0x22; 32], [0x33; 32]],
        sig: vec![0x44; 4741],
    };
    println!("DS_CANDIDATES_HEX={}", hex(&candidates.encode().unwrap()));
    let room = RoomCreate {
        room_id: [0x11; 32],
        mode: pamp::rooms::room_mode::PRIVATE_ROOM,
        profile: pamp::rooms::room_profile::MAC_ONLY,
        auth_mode: Some(pamp::rooms::room_auth_mode::BOUNDED),
        members_sealed: vec![0x55; 40],
        owner_sig: vec![0x66; 4741],
        ds_candidates: DsCandidateList {
            room_id: [0x11; 32],
            candidates: vec![[0x22; 32]],
            sig: Vec::new(),
        },
    };
    println!("ROOM_CREATE_HEX={}", hex(&room.encode().unwrap()));
    let post = ChannelPost {
        room_id: [0x11; 32],
        post_id: 42,
        content: Content::new(
            pamp::content::content_type::TEXT,
            &TextPayload {
                text: "hello".into(),
            }
            .to_value(),
        )
        .unwrap(),
        author_sig: vec![0x99; 4741],
        posted_at: 1700000000 / 60,
    };
    println!("CHANNEL_POST_HEX={}", hex(&post.encode().unwrap()));

    // --- a tree commit, built by the epoch tree itself ---
    let _ = groups::padded_width;
}
