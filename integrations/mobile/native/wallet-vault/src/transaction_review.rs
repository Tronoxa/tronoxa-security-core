use crate::{NativeVault, VaultError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferNetwork {
    TronMainnet,
    BscMainnet,
    BscTestnet,
    TronNile,
    TronShasta,
}

impl TransferNetwork {
    pub(crate) fn is_tron(self) -> bool {
        matches!(self, Self::TronMainnet | Self::TronNile | Self::TronShasta)
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::TronMainnet => "mainnet",
            Self::TronNile => "nile",
            Self::TronShasta => "shasta",
            Self::BscMainnet => "bsc-mainnet",
            Self::BscTestnet => "bsc-testnet",
        }
    }
}

/// The native transaction decoder supplies the display model and the network
/// verified from these bytes. TRON also encodes the owner in its contract.
/// Unsigned EVM transfers have no sender field.
pub struct DecodedTransfer<D> {
    pub network: TransferNetwork,
    pub tron_owner: Option<String>,
    pub tron_permission_id: u32,
    pub display: D,
}

pub(crate) enum SigningPayload<'a> {
    Transaction(&'a [u8]),
    Sponsorship(&'a str),
}

/// Implement only inside the trusted native payment flow. Decode the entire
/// canonical unsigned transfer and reject unsupported contracts, signed or
/// trailing data, and invalid chain references. TRON needs a trusted block
/// reference for network binding; EVM needs the signed chain ID. The display
/// must include all operation details and fees relevant to approval.
pub trait NativeTransferDecoder {
    type Display;
    fn decode(&self, unsigned: &[u8]) -> Result<DecodedTransfer<Self::Display>, VaultError>;

    /// True only when native confirmation shows the external TRON owner, the
    /// local signer and the permission (including owner permission 0).
    fn reviews_external_owner(&self) -> bool {
        false
    }
}

pub struct NativeTransactionReview<D> {
    wallet_id: String,
    network: TransferNetwork,
    sender: String,
    unsigned: Option<Box<[u8]>>,
    display: D,
}

impl<D> NativeTransactionReview<D> {
    pub fn prepare(
        decoder: &impl NativeTransferDecoder<Display = D>,
        wallet_id: &str,
        network: TransferNetwork,
        sender: &str,
        unsigned: &[u8],
    ) -> Result<Self, VaultError> {
        if wallet_id.is_empty() || sender.is_empty() || unsigned.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        let unsigned = Box::<[u8]>::from(unsigned);
        let decoded = decoder.decode(&unsigned)?;
        if network != decoded.network {
            return Err(VaultError::InvalidInput);
        }
        if network.is_tron() {
            let owner = decoded
                .tron_owner
                .as_deref()
                .ok_or(VaultError::InvalidInput)?;
            if owner != sender
                && decoded.tron_permission_id == 0
                && !decoder.reviews_external_owner()
            {
                return Err(VaultError::AddressMismatch);
            }
        } else if decoded.tron_owner.is_some() || decoded.tron_permission_id != 0 {
            return Err(VaultError::InvalidInput);
        }
        Ok(Self {
            wallet_id: wallet_id.to_owned(),
            network,
            sender: sender.to_owned(),
            unsigned: Some(unsigned),
            display: decoded.display,
        })
    }

    pub fn display(&self) -> &D {
        &self.display
    }

    pub fn sender(&self) -> &str {
        &self.sender
    }

    pub fn network(&self) -> TransferNetwork {
        self.network
    }

    pub fn cancel(&mut self) {
        self.unsigned = None;
    }

    /// Only a confirmation from the trusted native UI may consume a review.
    /// The call cannot supply a new wallet, chain, digest or transaction.
    pub fn confirm(&mut self, vault: &NativeVault) -> Result<[u8; 65], VaultError> {
        let unsigned = self.unsigned.take().ok_or(VaultError::StaleDraft)?;
        vault.sign_reviewed(
            &self.wallet_id,
            self.network,
            &self.sender,
            SigningPayload::Transaction(&unsigned),
        )
    }
}
