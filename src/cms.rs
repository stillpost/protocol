//! CMS AuthEnvelopedData with a single ML-KEM-1024 KEMRecipientInfo
//! (RFC 5083 / 5084 / 9629 / 9936), byte-compatible with the Go `cms`
//! package. See that package for the full structure diagram.

use crate::crypto::{self, DecapKey, EncapKey};
use crate::der::{self, Node};
use crate::{bail, Error, Result};

const KEK_LENGTH: u64 = 32;
const TAG_SIZE: u64 = 16;

pub fn encrypt(plaintext: &[u8], recipient_ski: &[u8], ek: &EncapKey) -> Result<Vec<u8>> {
    if recipient_ski.len() != crypto::FINGERPRINT_SIZE {
        bail!("cms: recipient SKI must be a 48-octet fingerprint");
    }
    let cek = crypto::random_vec(32)?;
    let nonce = crypto::random_vec(12)?;
    let (ct, tag) = crypto::aes_gcm_encrypt(&cek, &nonce, plaintext, &[])?;
    let (shared, kemct) = crypto::encapsulate(ek)?;

    let wrap_alg = der::seq(&[&der::oid(crypto::OID_AES256_WRAP)]);
    let other = crypto::kem_other_info(&wrap_alg, KEK_LENGTH);
    let kek = crypto::derive_kek(&shared, &other, KEK_LENGTH as usize)?;
    let wrapped = crypto::aes_key_wrap(&kek, &cek)?;

    let kemri = der::seq(&[
        &der::int(0),
        &der::ctx(0, false, recipient_ski),
        &der::seq(&[&der::oid(crypto::OID_MLKEM1024)]),
        &der::octet_string(&kemct),
        &der::seq(&[&der::oid(crypto::OID_HKDF_SHA256)]),
        &der::int(KEK_LENGTH),
        &wrap_alg,
        &der::octet_string(&wrapped),
    ]);
    // [4] IMPLICIT OtherRecipientInfo.
    let ori_inner = der::raw(&[&der::oid(crypto::OID_ORI_KEM), &kemri]);
    let recipients = der::set(&[&der::ctx(4, true, &ori_inner)]);
    let eci = der::seq(&[
        &der::oid(crypto::OID_DATA),
        &der::seq(&[
            &der::oid(crypto::OID_AES256_GCM),
            &der::seq(&[&der::octet_string(&nonce), &der::int(TAG_SIZE)]),
        ]),
        &der::ctx(0, false, &ct),
    ]);
    Ok(der::seq(&[&der::int(0), &recipients, &eci, &der::octet_string(&tag)]))
}

/// Returns the recipient SKI named in the blob, without decrypting. Lets a
/// client select which of its keys (device key or one-time prekey) applies.
pub fn recipient_ski(blob: &[u8]) -> Result<Vec<u8>> {
    let (kids, kemri) = parse_outer(blob)?;
    let _ = kids;
    Ok(kemri[1].content.clone())
}

pub fn decrypt(blob: &[u8], expect_ski: &[u8], dk: &DecapKey) -> Result<Vec<u8>> {
    let (kids, k) = parse_outer(blob)?;
    let ski = &k[1].content;
    if ski.len() != crypto::FINGERPRINT_SIZE {
        bail!("cms: SKI must be a 48-octet fingerprint");
    }
    if !expect_ski.is_empty() && ski.as_slice() != expect_ski {
        bail!("cms: recipient identifier mismatch");
    }
    if !k[2].is_alg_id(crypto::OID_MLKEM1024) {
        bail!("cms: kem algorithm is not ML-KEM-1024");
    }
    expect_octets(&k[3], "kemct")?;
    if !k[4].is_alg_id(crypto::OID_HKDF_SHA256) {
        bail!("cms: kdf algorithm is not HKDF-SHA-256");
    }
    if k[5].uint()? != KEK_LENGTH {
        bail!("cms: kekLength outside profile");
    }
    if !k[6].is_alg_id(crypto::OID_AES256_WRAP) {
        bail!("cms: wrap algorithm must be id-aes256-wrap");
    }
    expect_octets(&k[7], "encryptedKey")?;

    // EncryptedContentInfo.
    let eci = kids[2].expect_seq()?;
    if eci.len() != 3 || !eci[0].is_oid(crypto::OID_DATA) {
        bail!("cms: malformed EncryptedContentInfo");
    }
    let alg = eci[1].expect_seq()?;
    if alg.len() != 2 || !alg[0].is_oid(crypto::OID_AES256_GCM) {
        bail!("cms: content encryption must be AES-256-GCM");
    }
    let gcm = alg[1].expect_seq()?;
    if gcm.len() != 2 || gcm[1].uint()? != TAG_SIZE {
        bail!("cms: aes-ICVlen must be explicit 16");
    }
    expect_octets(&gcm[0], "aes-nonce")?;
    let nonce = &gcm[0].content;
    if eci[2].class != 2 || eci[2].tag != 0 || eci[2].constructed {
        bail!("cms: encryptedContent must be [0] IMPLICIT");
    }
    expect_octets(&kids[3], "mac")?;

    let shared = crypto::decapsulate(dk, &k[3].content)?;
    let other = crypto::kem_other_info(&k[6].raw, KEK_LENGTH);
    let kek = crypto::derive_kek(&shared, &other, KEK_LENGTH as usize)?;
    let cek = crypto::aes_key_unwrap(&kek, &k[7].content)
        .map_err(|_| Error::new("cms: key unwrap failed (wrong recipient or corrupted data)"))?;
    crypto::aes_gcm_decrypt(&cek, nonce, &eci[2].content, &kids[3].content, &[])
}

fn expect_octets(n: &Node, what: &str) -> Result<()> {
    if n.class != 0 || n.tag != 0x04 || n.constructed {
        bail!("cms: {what} must be an OCTET STRING");
    }
    Ok(())
}

fn parse_outer(blob: &[u8]) -> Result<(Vec<Node>, Vec<Node>)> {
    let (root, rest) = der::parse(blob)?;
    if !rest.is_empty() {
        bail!("cms: trailing bytes");
    }
    let kids = root.expect_seq()?;
    if kids.len() != 4 || kids[0].uint()? != 0 {
        bail!("cms: malformed AuthEnvelopedData");
    }
    if kids[1].class != 0 || kids[1].tag != 0x11 || !kids[1].constructed {
        bail!("cms: recipientInfos must be a SET");
    }
    let ris = kids[1].children()?;
    if ris.len() != 1 || ris[0].class != 2 || ris[0].tag != 4 || !ris[0].constructed {
        bail!("cms: exactly one [4] OtherRecipientInfo is permitted");
    }
    let ori = ris[0].children()?;
    if ori.len() != 2 || !ori[0].is_oid(crypto::OID_ORI_KEM) {
        bail!("cms: oriType is not id-ori-kem");
    }
    let kemri = ori[1].expect_seq()?;
    if kemri.len() != 8 || kemri[0].uint()? != 0 {
        bail!("cms: KEMRecipientInfo must be version 0 with 8 elements");
    }
    if kemri[1].class != 2 || kemri[1].tag != 0 || kemri[1].constructed {
        bail!("cms: rid must be [0] subjectKeyIdentifier");
    }
    Ok((kids, kemri))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_fail_closed() {
        let dk = crypto::mlkem_from_seed(&crypto::random_vec(64).unwrap()).unwrap();
        let spki = crypto::mlkem_spki(&dk);
        let ski = crypto::fingerprint(&spki);
        let ek = crypto::parse_mlkem_spki(&spki).unwrap();
        let blob = encrypt(b"relay must not read", &ski, &ek).unwrap();
        assert_eq!(recipient_ski(&blob).unwrap(), ski);
        assert_eq!(decrypt(&blob, &ski, &dk).unwrap(), b"relay must not read");

        let other = crypto::mlkem_from_seed(&crypto::random_vec(64).unwrap()).unwrap();
        assert!(decrypt(&blob, &ski, &other).is_err());
        let mut bad = blob.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(decrypt(&bad, &ski, &dk).is_err());
    }
}
