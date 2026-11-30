//! WebAssembly binding: a single JSON dispatch entry point over
//! [`crate::client`]. Errors surface as JS exceptions with the core's
//! message; there is no partial or plaintext fallback on failure.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn call(method: &str, args_json: &str) -> Result<String, JsValue> {
    let args: serde_json::Value =
        serde_json::from_str(args_json).map_err(|e| JsValue::from_str(&format!("bad arguments: {e}")))?;
    crate::client::call(method, &args)
        .map(|v| v.to_string())
        .map_err(|e| JsValue::from_str(&e.0))
}
