//! Private ABI for store-owned platform code. Plaintext display buffers belong
//! exclusively to the authenticated native export/backup renderer.
use crate::{
    import_feedback::{TvImportFeedback, MAX_INPUT_BYTES},
    ImportDraft, ImportKind, NativeVault, Preview, VaultError,
};
use std::{
    ffi::{c_char, CStr, CString},
    path::Path,
    ptr, slice, str,
};
use zeroize::{Zeroize, Zeroizing};
mod review;

pub struct VaultDraft {
    input: ImportDraft,
    selection: Option<Preview>,
}

fn status(result: Result<(), VaultError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(VaultError::InvalidInput) => 1,
        Err(VaultError::InvalidPath) => 2,
        Err(VaultError::Corrupt) => 3,
        Err(VaultError::AddressMismatch) => 4,
        Err(VaultError::DuplicateAddress) => 5,
        Err(VaultError::DuplicateName) => 6,
        Err(VaultError::Unavailable) => 7,
        Err(VaultError::MigrationConflict) => 8,
        Err(VaultError::StaleDraft) => 9,
    }
}

unsafe fn text<'a>(p: *const c_char) -> Result<&'a str, VaultError> {
    if p.is_null() {
        return Err(VaultError::InvalidInput);
    }
    CStr::from_ptr(p)
        .to_str()
        .map_err(|_| VaultError::InvalidInput)
}

unsafe fn store(directory: *const c_char, key: *const u8) -> Result<NativeVault, VaultError> {
    if key.is_null() {
        return Err(VaultError::Unavailable);
    }
    Ok(NativeVault::new(
        Path::new(text(directory)?),
        *key.cast::<[u8; 32]>(),
    ))
}

unsafe fn wallet_id<'a>(id: *const u8, length: usize) -> Result<&'a str, VaultError> {
    if id.is_null() || length == 0 || length > isize::MAX as usize {
        return Err(VaultError::InvalidInput);
    }
    str::from_utf8(slice::from_raw_parts(id, length)).map_err(|_| VaultError::InvalidInput)
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_account_catalog(
    directory: *const c_char,
    key: *const u8,
    out_json: *mut *mut c_char,
) -> i32 {
    json_result(out_json, || store(directory, key)?.catalog_json())
}

unsafe fn json_result(
    out_json: *mut *mut c_char,
    read: impl FnOnce() -> Result<String, VaultError>,
) -> i32 {
    status((|| {
        if out_json.is_null() {
            return Err(VaultError::InvalidInput);
        }
        out_json.write(ptr::null_mut());
        let catalog = read()?;
        let json = CString::new(catalog).map_err(|_| VaultError::Corrupt)?;
        out_json.write(json.into_raw());
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_wallet_metadata(
    directory: *const c_char,
    key: *const u8,
    out: *mut *mut c_char,
) -> i32 {
    json_result(out, || store(directory, key)?.public_metadata())
}

unsafe fn bounded_input<'a>(
    p: *const u8,
    len: usize,
    limit: usize,
) -> Result<&'a [u8], VaultError> {
    if p.is_null() || len == 0 || len > limit {
        return Err(VaultError::InvalidInput);
    }
    Ok(slice::from_raw_parts(p, len))
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_wallet_mutate(
    directory: *const c_char,
    key: *const u8,
    json: *const u8,
    len: usize,
) -> i32 {
    status((|| {
        store(directory, key)?.mutate_wallet(bounded_input(json, len, 1 << 20)?)
    })())
}

#[repr(C)]
pub(super) struct TvSecretBytes {
    pub data: *mut u8,
    pub len: usize,
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_native_reveal(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    id_len: usize,
    purpose: u32,
    out: *mut TvSecretBytes,
) -> i32 {
    status((|| {
        if out.is_null() {
            return Err(VaultError::InvalidInput);
        }
        out.write(TvSecretBytes {
            data: ptr::null_mut(),
            len: 0,
        });
        let mnemonic_only = match purpose {
            0 => false,
            1 => true,
            _ => return Err(VaultError::InvalidInput),
        };
        let mut secret =
            store(directory, key)?.reveal_native(wallet_id(id, id_len)?, mnemonic_only)?;
        let buffer = std::mem::take(&mut *secret).into_boxed_slice();
        let len = buffer.len();
        out.write(TvSecretBytes {
            data: Box::into_raw(buffer).cast(),
            len,
        });
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_secret_free(out: *mut TvSecretBytes) {
    if let Some(bytes) = out.as_mut() {
        if !bytes.data.is_null() {
            let mut boxed = Box::from_raw(ptr::slice_from_raw_parts_mut(bytes.data, bytes.len));
            boxed.zeroize();
            drop(boxed);
        }
        *bytes = TvSecretBytes {
            data: ptr::null_mut(),
            len: 0,
        };
    }
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_catalog_free(json: *mut c_char) {
    if !json.is_null() {
        drop(CString::from_raw(json));
    }
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_account_select(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    length: usize,
) -> i32 {
    status((|| {
        let vault = store(directory, key)?;
        if id.is_null() && length == 0 {
            return vault.clear_active();
        }
        vault.select_account(wallet_id(id, length)?)
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_verify_legacy_secret(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    id_len: usize,
    secret: *const u8,
    len: usize,
) -> i32 {
    status((|| {
        store(directory, key)?
            .verify_legacy_secret(wallet_id(id, id_len)?, bounded_input(secret, len, 1 << 20)?)
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_active_tron_address(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    status((|| {
        if out.is_null() || capacity == 0 || capacity > isize::MAX as usize {
            return Err(VaultError::InvalidInput);
        }
        ptr::write_bytes(out, 0, capacity);
        let address = store(directory, key)?.active_tron_address(wallet_id(id, length)?)?;
        if address.len() >= capacity {
            return Err(VaultError::InvalidInput);
        }
        ptr::copy_nonoverlapping(address.as_ptr(), out, address.len());
        Ok(())
    })())
}

#[no_mangle]
pub(super) extern "C" fn tv_draft_new(kind: u32) -> *mut VaultDraft {
    let kind = match kind {
        0 => ImportKind::Mnemonic,
        1 => ImportKind::PrivateKey,
        _ => return ptr::null_mut(),
    };
    Box::into_raw(Box::new(VaultDraft {
        input: ImportDraft::new(kind),
        selection: None,
    }))
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_free(draft: *mut VaultDraft) {
    if !draft.is_null() {
        drop(Box::from_raw(draft));
    }
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_edit(
    draft: *mut VaultDraft,
    input: *const u8,
    length: usize,
) -> i32 {
    status((|| {
        let d = draft.as_mut().ok_or(VaultError::InvalidInput)?;
        d.selection = None;
        // Clear even if the platform hands us malformed text.
        d.input.edit("")?;
        if length == 0 {
            return Ok(());
        }
        if input.is_null() || length > MAX_INPUT_BYTES {
            return Err(VaultError::InvalidInput);
        }
        let value = str::from_utf8(slice::from_raw_parts(input, length))
            .map_err(|_| VaultError::InvalidInput)?;
        d.input.edit(value).map(|_| ())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_feedback(
    draft: *const VaultDraft,
    out: *mut TvImportFeedback,
) -> i32 {
    status((|| {
        if out.is_null() {
            return Err(VaultError::InvalidInput);
        }
        out.write(TvImportFeedback::empty());
        let d = draft.as_ref().ok_or(VaultError::InvalidInput)?;
        out.write(d.input.feedback()?);
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_suggestion(
    draft: *const VaultDraft,
    revision: u64,
    index: u32,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    status((|| {
        if out.is_null() || capacity == 0 {
            return Err(VaultError::InvalidInput);
        }
        *out = 0;
        let d = draft.as_ref().ok_or(VaultError::InvalidInput)?;
        let word = d.input.suggestion(revision, index)?;
        if capacity <= word.len() {
            return Err(VaultError::InvalidInput);
        }
        ptr::copy_nonoverlapping(word.as_ptr(), out, word.len());
        *out.add(word.len()) = 0;
        Ok(())
    })())
}

unsafe fn address_preview(
    draft: &VaultDraft,
    child: u32,
    out: *mut u8,
    capacity: usize,
) -> Result<Preview, VaultError> {
    if out.is_null() || capacity < 35 {
        return Err(VaultError::InvalidInput);
    }
    *out = 0;
    let preview = draft.input.preview(child)?;
    let bytes = preview.address().as_bytes();
    if bytes.len() != 34 {
        return Err(VaultError::Corrupt);
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    *out.add(34) = 0;
    Ok(preview)
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_address(
    draft: *const VaultDraft,
    child: u32,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    status((|| {
        let d = draft.as_ref().ok_or(VaultError::InvalidInput)?;
        address_preview(d, child, out, capacity).map(|_| ())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_select(
    draft: *mut VaultDraft,
    child: u32,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    status((|| {
        let d = draft.as_mut().ok_or(VaultError::InvalidInput)?;
        d.selection = None;
        d.selection = Some(address_preview(d, child, out, capacity)?);
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_initialize_empty(
    directory: *const c_char,
    key: *const u8,
) -> i32 {
    status(store(directory, key).and_then(|v| v.initialize_empty()))
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_migrate_v1(
    directory: *const c_char,
    key: *const u8,
    snapshot: *const u8,
    length: usize,
) -> i32 {
    status((|| {
        if snapshot.is_null() || length > isize::MAX as usize {
            return Err(VaultError::InvalidInput);
        }
        store(directory, key)?.migrate_snapshot(slice::from_raw_parts(snapshot, length))?;
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_migrate_v2(
    directory: *const c_char,
    key: *const u8,
    old_key: *const u8,
    envelope: *const u8,
    length: usize,
) -> i32 {
    status((|| {
        if envelope.is_null() || length > isize::MAX as usize || old_key.is_null() {
            return Err(VaultError::InvalidInput);
        }
        let key_v2 = Zeroizing::new(*old_key.cast::<[u8; 32]>());
        store(directory, key)?.migrate_v2(slice::from_raw_parts(envelope, length), &key_v2)?;
        Ok(())
    })())
}

#[no_mangle]
pub(super) unsafe extern "C" fn tv_draft_commit(
    draft: *mut VaultDraft,
    directory: *const c_char,
    key: *const u8,
    id: *const c_char,
    name: *const c_char,
    created_at: *const c_char,
) -> i32 {
    status((|| {
        let d = draft.as_mut().ok_or(VaultError::InvalidInput)?;
        let preview = d.selection.as_ref().ok_or(VaultError::StaleDraft)?;
        store(directory, key)?.import(
            &mut d.input,
            preview,
            text(id)?,
            text(name)?,
            text(created_at)?,
        )?;
        d.selection = None;
        Ok(())
    })())
}
