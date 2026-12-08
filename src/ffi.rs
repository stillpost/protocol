//! C ABI over [`crate::client`], for the native clients. The contract:
//!
//! - `sp_abi_version()` returns the ABI revision; a client built against
//!   revision 1 refuses to load a core that reports anything else.
//! - `sp_call(method, args_json, &out_json)` mirrors the wasm `call`:
//!   method name, JSON arguments, JSON result. `sp_call_bin` adds the
//!   bulk-data argument and binary result the attachment methods need.
//! - Every function returns 0 on success and 1 on failure; the failure
//!   message is the core's own, retrievable with `sp_last_error()` and
//!   valid until the next call on the same thread.
//! - Returned strings and buffers are heap-allocated by the core and
//!   freed by the caller with `sp_string_free` / `sp_buf_free`. Nothing
//!   else crosses the boundary, so there is no allocator to share.
//!
//! There is no partial result and no plaintext fallback on failure, per
//! the core's own contract.

use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use crate::Error;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

/// ABI revision. Bump on any change to signatures or semantics here.
pub const SP_ABI_VERSION: u32 = 1;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new(String::new()).unwrap());
}

fn set_error(msg: &str) {
    // Truncate rather than fail: an error message that cannot fit is
    // still an error message.
    let trimmed = if msg.len() > 1024 { &msg[..1024] } else { msg };
    LAST_ERROR.with(|e| {
        if let Ok(fresh) = CString::new(trimmed) {
            *e.borrow_mut() = fresh;
        }
    });
}

fn last_error_cstr() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// ABI revision of this core.
#[unsafe(no_mangle)]
pub extern "C" fn sp_abi_version() -> u32 {
    SP_ABI_VERSION
}

/// Human-readable core version, valid for the process lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn sp_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// The last error message on this thread, empty string when none.
#[unsafe(no_mangle)]
pub extern "C" fn sp_last_error() -> *const c_char {
    last_error_cstr()
}

/// Frees a string the core returned.
///
/// # Safety
/// `s` must be a pointer this ABI returned, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sp_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: caller promised this pointer came from this ABI.
        unsafe { drop(CString::from_raw(s)) };
    }
}

/// Frees a buffer the core returned.
///
/// # Safety
/// `p`/`len` must describe a buffer this ABI returned, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sp_buf_free(p: *mut u8, len: usize) {
    if !p.is_null() && len > 0 {
        // SAFETY: caller promised this pointer came from this ABI.
        unsafe { drop(Vec::from_raw_parts(p, len, len)) };
    }
}

fn method_of(m: *const c_char) -> Option<String> {
    if m.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(m) }.to_str().ok().map(String::from)
}

fn args_of(a: *const c_char) -> Option<String> {
    if a.is_null() {
        return Some("{}".into());
    }
    unsafe { CStr::from_ptr(a) }.to_str().ok().map(String::from)
}

/// JSON dispatch. On success writes a heap JSON string to `*out_json`
/// (free with `sp_string_free`). Returns 0 on success, 1 on failure.
///
/// # Safety
/// `method` and `args_json` must be valid C strings or null (args only);
/// `out_json` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sp_call(
    method: *const c_char,
    args_json: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    // SAFETY: caller promised out_json is a valid pointer; the rest of this
    // body only writes through it.
    unsafe { *out_json = ptr::null_mut() };
    let Some(method) = method_of(method) else {
        set_error("ffi: method is not valid UTF-8");
        return 1;
    };
    let Some(args) = args_of(args_json) else {
        set_error("ffi: arguments are not valid UTF-8");
        return 1;
    };
    let parsed: serde_json::Value = match serde_json::from_str(&args) {
        Ok(v) => v,
        Err(e) => {
            set_error(&format!("ffi: bad arguments: {e}"));
            return 1;
        }
    };
    // A panic crossing the FFI boundary aborts the host process; any panic
    // raised on attacker-supplied bytes is reported as an error instead.
    let result = catch_unwind(AssertUnwindSafe(|| crate::client::call(&method, &parsed)));
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(_) => Err(Error::new("ffi: internal panic while processing input")),
    };
    match outcome {
        Ok(v) => match CString::new(v.to_string()) {
            Ok(s) => {
                // SAFETY: as above.
                unsafe { *out_json = s.into_raw() };
                0
            }
            Err(e) => {
                set_error(&format!("ffi: result contained a NUL: {e}"));
                1
            }
        },
        Err(e) => {
            set_error(&e.0);
            1
        }
    }
}

/// Binary dispatch (attachments). `data`/`data_len` is the bulk input;
/// on success the core allocates the binary result into `*out_bin` with
/// `*out_len` (free with `sp_buf_free`). Returns 0 or 1 as `sp_call`.
///
/// # Safety
/// Same rules as `sp_call`; `data` must be readable for `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sp_call_bin(
    method: *const c_char,
    args_json: *const c_char,
    data: *const u8,
    data_len: usize,
    out_bin: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: caller promised out_bin/out_len are valid pointers.
    unsafe { *out_bin = ptr::null_mut() };
    unsafe { *out_len = 0 };
    let Some(method) = method_of(method) else {
        set_error("ffi: method is not valid UTF-8");
        return 1;
    };
    let Some(args) = args_of(args_json) else {
        set_error("ffi: arguments are not valid UTF-8");
        return 1;
    };
    let parsed: serde_json::Value = match serde_json::from_str(&args) {
        Ok(v) => v,
        Err(e) => {
            set_error(&format!("ffi: bad arguments: {e}"));
            return 1;
        }
    };
    let slice = if data.is_null() || data_len == 0 {
        &[][..]
    } else {
        // SAFETY: caller promised data/data_len describe a readable buffer.
        unsafe { std::slice::from_raw_parts(data, data_len) }
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        crate::client::call_bin(&method, &parsed, slice)
    }));
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(_) => Err(Error::new("ffi: internal panic while processing input")),
    };
    match outcome {
        Ok(v) => {
            let mut boxed = v.into_boxed_slice();
            let ptr = boxed.as_mut_ptr();
            let len = boxed.len();
            std::mem::forget(boxed);
            // SAFETY: as above.
            unsafe { *out_bin = ptr };
            unsafe { *out_len = len };
            0
        }
        Err(e) => {
            set_error(&e.0);
            1
        }
    }
}
