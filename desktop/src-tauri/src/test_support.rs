use crate::{contacts::IntegrityKeyStore, identity_store::IdentityStoreError};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct MemoryIntegrityStore(Mutex<Option<[u8; 32]>>);

impl IntegrityKeyStore for MemoryIntegrityStore {
    fn get_integrity_key(&self) -> Result<Zeroizing<[u8; 32]>, IdentityStoreError> {
        self.0
            .lock()
            .unwrap()
            .map(Zeroizing::new)
            .ok_or(IdentityStoreError::NotFound)
    }
    fn set_integrity_key(&self, key: &[u8; 32]) -> Result<(), IdentityStoreError> {
        *self.0.lock().unwrap() = Some(*key);
        Ok(())
    }
}
