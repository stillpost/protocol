//! COSE_Sign1 profile (RFC 9052 with ML-DSA-87, RFC 9964), mirroring the Go
//! `cose` package. Untagged; empty unprotected header; protected header
//! {1: alg, 3: content type, 4: kid}; Sig_structure
//! ["Signature1", protected, external_aad, payload].

use crate::cbor::{self, Value};
use crate::crypto::{self, SignKey, VerifyKey};
use crate::{Result, bail};

pub const LABEL_ALG: u64 = 1;
pub const LABEL_CONTENT_TYPE: u64 = 3;
pub const LABEL_KID: u64 = 4;

#[derive(Debug, Clone)]
pub struct Sign1 {
    pub protected: Vec<u8>,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn protected_header(content_type: &str, kid: &[u8]) -> Result<Vec<u8>> {
    cbor::encode(&Value::Map(vec![
        (
            Value::Uint(LABEL_ALG),
            Value::NInt(crypto::COSE_ALG_MLDSA87),
        ),
        (
            Value::Uint(LABEL_CONTENT_TYPE),
            Value::Text(content_type.into()),
        ),
        (Value::Uint(LABEL_KID), Value::Bytes(kid.to_vec())),
    ]))
}

fn sig_structure(protected: &[u8], aad: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    cbor::encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}

pub fn sign(
    sk: &SignKey,
    kid: &[u8],
    payload: &[u8],
    aad: &[u8],
    content_type: &str,
) -> Result<Vec<u8>> {
    let protected = protected_header(content_type, kid)?;
    let sig = crypto::sign(sk, &sig_structure(&protected, aad, payload)?);
    cbor::encode(&Value::Array(vec![
        Value::Bytes(protected),
        Value::Map(vec![]),
        Value::Bytes(payload.to_vec()),
        Value::Bytes(sig),
    ]))
}

pub fn parse(blob: &[u8]) -> Result<Sign1> {
    let v = cbor::decode(blob)?;
    let arr = cbor::as_array(&v)?;
    if arr.len() != 4 {
        bail!("cose: COSE_Sign1 must have 4 elements, got {}", arr.len());
    }
    let protected = cbor::as_bytes(&arr[0])?.to_vec();
    if !cbor::as_map(&arr[1])?.is_empty() {
        bail!("cose: unprotected header must be empty in the SPT/1 profile");
    }
    Ok(Sign1 {
        protected,
        payload: cbor::as_bytes(&arr[2])?.to_vec(),
        signature: cbor::as_bytes(&arr[3])?.to_vec(),
    })
}

impl Sign1 {
    fn header(&self) -> Result<Value> {
        cbor::decode(&self.protected)
    }

    pub fn kid(&self) -> Result<Vec<u8>> {
        let h = self.header()?;
        match h.map_get_uint(LABEL_KID) {
            Some(v) => Ok(cbor::as_bytes(v)?.to_vec()),
            None => bail!("cose: protected header missing kid"),
        }
    }

    pub fn content_type(&self) -> Result<String> {
        let h = self.header()?;
        match h.map_get_uint(LABEL_CONTENT_TYPE) {
            Some(v) => Ok(cbor::as_text(v)?.to_string()),
            None => bail!("cose: protected header missing content type"),
        }
    }

    /// Checks the header profile (alg -50, expected content type) and the
    /// ML-DSA-87 signature.
    pub fn verify(&self, pk: &VerifyKey, aad: &[u8], expected_ct: &str) -> Result<()> {
        let h = self.header()?;
        match h.map_get_uint(LABEL_ALG) {
            Some(Value::NInt(a)) if *a == crypto::COSE_ALG_MLDSA87 => {}
            _ => bail!("cose: alg is not the registered ML-DSA-87 identifier"),
        }
        if self.content_type()? != expected_ct {
            bail!("cose: unexpected content type");
        }
        crypto::verify(
            pk,
            &sig_structure(&self.protected, aad, &self.payload)?,
            &self.signature,
        )
    }
}
