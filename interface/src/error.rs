//! Program error codes, surfaced as `ProgramError::Custom(code)`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The registry account does not match `[REGISTRY_SEED, wallet]`.
    InvalidRegistryAddress = 0,
    /// The registry account is already initialized.
    AlreadyInitialized = 1,
    /// The registry account is not initialized.
    Uninitialized = 2,
    /// The root is the zero root.
    ZeroRoot = 3,
    /// The signing wallet is not the one the registry belongs to.
    WalletMismatch = 4,
    /// `Close` was asked to send the lamports to the registry itself.
    InvalidDestination = 5,
    /// The key set of the authorization is not a canonical key set.
    InvalidKeySet = 6,
    /// The authorizing key is not the ML-DSA-44 key of the registered root:
    /// its Merkle proof, with the key set, does not lead to the root.
    KeyNotInRoot = 7,
    /// The ML-DSA-44 signature does not verify for the registry's current
    /// state and this instruction.
    InvalidSignature = 8,
    /// The instruction was invoked through CPI, not as an instruction of the
    /// transaction itself.
    NotTopLevel = 9,
    /// `Update` or `Close` in the slot the registry was created or last
    /// updated in.
    UpdatedThisSlot = 10,
    /// The authorization's expiry slot has passed.
    AuthorizationExpired = 11,
}

impl RegistryError {
    pub const ALL: [RegistryError; 12] = [
        RegistryError::InvalidRegistryAddress,
        RegistryError::AlreadyInitialized,
        RegistryError::Uninitialized,
        RegistryError::ZeroRoot,
        RegistryError::WalletMismatch,
        RegistryError::InvalidDestination,
        RegistryError::InvalidKeySet,
        RegistryError::KeyNotInRoot,
        RegistryError::InvalidSignature,
        RegistryError::NotTopLevel,
        RegistryError::UpdatedThisSlot,
        RegistryError::AuthorizationExpired,
    ];

    /// The error for a `ProgramError::Custom` code, if it is one of ours.
    pub fn from_u32(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|e| *e as u32 == code)
    }
}

impl From<RegistryError> for u32 {
    fn from(e: RegistryError) -> Self {
        e as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_roundtrip() {
        for (i, e) in RegistryError::ALL.into_iter().enumerate() {
            assert_eq!(e as u32, i as u32);
            assert_eq!(RegistryError::from_u32(e as u32), Some(e));
        }
        assert_eq!(
            RegistryError::from_u32(RegistryError::ALL.len() as u32),
            None
        );
    }
}
