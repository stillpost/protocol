//! WebAssembly binding: a single JSON dispatch entry point over
//! [`crate::client`]. Errors surface as JS exceptions with the core's
//! message; there is no partial or plaintext fallback on failure.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn call(method: &str, args_json: &str) -> Result<String, JsValue> {
    let args: serde_json::Value = serde_json::from_str(args_json)
        .map_err(|e| JsValue::from_str(&format!("bad arguments: {e}")))?;
    crate::client::call(method, &args)
        .map(|v| v.to_string())
        .map_err(|e| JsValue::from_str(&e.0))
}

/// Bulk-data entry point (attachments); see `client::call_bin`.
#[wasm_bindgen]
pub fn call_bin(method: &str, args_json: &str, data: &[u8]) -> Result<Vec<u8>, JsValue> {
    let args: serde_json::Value = serde_json::from_str(args_json)
        .map_err(|e| JsValue::from_str(&format!("bad arguments: {e}")))?;
    crate::client::call_bin(method, &args, data).map_err(|e| JsValue::from_str(&e.0))
}

/// Streaming SHA-384 over a whole file (§14.4 digest).
#[wasm_bindgen]
pub struct FileHasher(crate::attachment::FileHasher);

#[wasm_bindgen]
impl FileHasher {
    #[wasm_bindgen(constructor)]
    pub fn new() -> FileHasher {
        FileHasher(Default::default())
    }
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data)
    }
    pub fn finish(self) -> String {
        crate::conformance::hex(&self.0.finish())
    }
}
