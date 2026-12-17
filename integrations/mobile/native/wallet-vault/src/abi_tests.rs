use super::ffi::*;
use crate::import_feedback::TvImportFeedback;
use std::ffi::{CStr, CString};
use tempfile::tempdir;

// Exercise the same ABI used by UIKit and Android JNI. All secrets here are public test vectors.
#[test]
fn native_form_boundary_returns_only_status_and_display_address() {
    let dir = tempdir().unwrap();
    let path = CString::new(dir.path().to_str().unwrap()).unwrap();
    let key = [0x55u8; 32];
    let id = c"receipt-1";
    let name = c"Imported";
    let date = c"2026-01-01T00:00:00Z";
    let text = b"test test test test test test test test test test test junk";
    unsafe {
        assert_eq!(tv_initialize_empty(path.as_ptr(), key.as_ptr()), 0);
        assert!(tv_draft_new(2).is_null());
        let draft = tv_draft_new(0);
        let mut address = [0xffu8; 35];
        assert_eq!(tv_draft_edit(draft, text.as_ptr(), text.len()), 0);
        assert_eq!(
            tv_draft_address(draft, 2, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(
            tv_draft_select(draft, 2, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(&address, b"TB7mhtkvfhsRBRhe5FuRa4tFXSEyGDe4eA\0");
        let commit = || {
            tv_draft_commit(
                draft,
                path.as_ptr(),
                key.as_ptr(),
                id.as_ptr(),
                name.as_ptr(),
                date.as_ptr(),
            )
        };
        assert_eq!(tv_draft_edit(draft, [0xff].as_ptr(), 1), 1);
        assert_eq!(commit(), 9); // An invalid edit cancels the approved selection.
        assert_eq!(tv_draft_edit(draft, text.as_ptr(), text.len()), 0);
        assert_eq!(
            tv_draft_address(draft, 1, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(commit(), 9); // Browsing rows cannot authorize an import.
        assert_eq!(
            tv_draft_select(draft, 2, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(
            tv_draft_address(draft, 1, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(commit(), 0);
        assert_eq!(commit(), 9);
        assert_eq!(tv_draft_edit(draft, text.as_ptr(), text.len()), 0);
        assert_eq!(
            tv_draft_select(draft, 2, address.as_mut_ptr(), address.len()),
            0
        );
        // The stored address is child 2 even though child 1 was rendered later.
        assert_eq!(
            tv_draft_commit(
                draft,
                path.as_ptr(),
                key.as_ptr(),
                c"receipt-2".as_ptr(),
                c"Other".as_ptr(),
                date.as_ptr()
            ),
            5
        );
        tv_draft_free(draft);
    }
}

unsafe fn edit_feedback(draft: *mut VaultDraft, text: &str) -> TvImportFeedback {
    assert_eq!(tv_draft_edit(draft, text.as_ptr(), text.len()), 0);
    let mut out = TvImportFeedback::empty();
    assert_eq!(tv_draft_feedback(draft, &mut out), 0);
    out
}

#[test]
fn mnemonic_feedback_matches_the_form_and_address_parser() {
    unsafe {
        let draft = tv_draft_new(0);
        let phrase = format!("\u{feff}{}JUNK\u{2003}", "TEST\u{a0}".repeat(11));
        let feedback = edit_feedback(draft, &phrase);
        assert_eq!((feedback.word_count, feedback.invalid_count), (12, 0));
        assert_eq!((feedback.valid_length, feedback.valid), (1, 1));
        let mut address = [0u8; 35];
        assert_eq!(
            tv_draft_address(draft, 2, address.as_mut_ptr(), address.len()),
            0
        );
        assert_eq!(&address, b"TB7mhtkvfhsRBRhe5FuRa4tFXSEyGDe4eA\0");

        let bad = edit_feedback(draft, "notaword test\u{85}test TEST \u{2028}badword");
        assert_eq!((bad.word_count, bad.invalid_count), (4, 3));
        assert_eq!(&bad.invalid_positions[..3], &[1, 2, 4]);
        assert_eq!((bad.valid_length, bad.valid), (0, 0));

        let bad_checksum = edit_feedback(draft, &"test ".repeat(12));
        assert_eq!(bad_checksum.invalid_count, 0);
        assert_eq!((bad_checksum.valid_length, bad_checksum.valid), (1, 0));
        let twenty_four = format!("{}art", "abandon ".repeat(23));
        let feedback = edit_feedback(draft, &twenty_four);
        assert_eq!((feedback.word_count, feedback.valid), (24, 1));
        for count in [15, 18, 21] {
            let other = edit_feedback(draft, &"test ".repeat(count));
            assert_eq!((other.valid_length, other.valid), (0, 0));
        }
        let many = edit_feedback(draft, &"x ".repeat(2048));
        assert_eq!((many.word_count, many.invalid_count), (2048, 2048));
        assert_eq!(many.invalid_positions[2047], 2048);

        let empty = edit_feedback(draft, "\u{feff}\t");
        assert_eq!((empty.word_count, empty.suggestion_count), (0, 0));
        tv_draft_free(draft);
    }
}

#[test]
fn dictionary_completions_are_native_draft_scoped_and_revision_checked() {
    unsafe {
        let draft = tv_draft_new(0);
        let feedback = edit_feedback(draft, "test\u{feff}AB");
        assert_eq!(feedback.suggestion_count, 8);
        let mut output = [0xffu8; 9];
        let suggestion = |revision, index, output: &mut [u8]| {
            tv_draft_suggestion(draft, revision, index, output.as_mut_ptr(), output.len())
        };
        assert_eq!(suggestion(feedback.revision, 0, &mut output), 0);
        assert_eq!(
            CStr::from_ptr(output.as_ptr().cast()).to_bytes(),
            b"abandon"
        );
        assert_eq!(suggestion(feedback.revision, 7, &mut output), 0);
        assert_eq!(
            CStr::from_ptr(output.as_ptr().cast()).to_bytes(),
            b"abstract"
        );
        assert_eq!(suggestion(feedback.revision, 8, &mut output), 1);
        assert_eq!(output[0], 0);
        assert_eq!(suggestion(feedback.revision, 0, &mut output[..7]), 1);
        assert_eq!(output[0], 0);
        let complete = edit_feedback(draft, "test able");
        assert_eq!(complete.suggestion_count, 0);
        assert_eq!(suggestion(feedback.revision, 0, &mut output), 9);
        assert_eq!(output[0], 0);
        let trailing = edit_feedback(draft, "test ab\u{2029}");
        assert_eq!(trailing.suggestion_count, 0);
        assert_eq!(tv_draft_edit(draft, [0xff].as_ptr(), 1), 1);
        assert_eq!(suggestion(trailing.revision, 0, &mut output), 9);
        tv_draft_free(draft);

        let key = tv_draft_new(1);
        let mut info = feedback;
        assert_eq!(tv_draft_feedback(key, &mut info), 1);
        assert_eq!((info.word_count, info.suggestion_count), (0, 0));
        assert_eq!(tv_draft_suggestion(key, 0, 0, output.as_mut_ptr(), 9), 1);
        assert_eq!(output[0], 0);
        tv_draft_free(key);
    }
}
