#[cfg(test)]
mod abi_tests;
mod account;
#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod crash_tests;
mod ffi;
mod import_feedback;
mod review_presentation;
mod snapshot;
mod transaction_review;
mod vault;
#[cfg(test)]
mod wallet_ops_tests;
mod wire_review;

pub use account::ImportKind;
pub use transaction_review::{
    DecodedTransfer, NativeTransactionReview, NativeTransferDecoder, TransferNetwork,
};
pub use vault::{ImportDraft, NativeVault, Preview};

// Fixed errors only. Parser, OS and crypto errors can contain input fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    InvalidInput,
    InvalidPath,
    Corrupt,
    AddressMismatch,
    DuplicateAddress,
    DuplicateName,
    Unavailable,
    MigrationConflict,
    StaleDraft,
}
