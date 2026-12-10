//! The shared secret type.

use core::fmt;

use crate::secret::constant_time;
use crate::secret::wipe::wipe_bytes;

/// A 32-byte shared secret. Wiped from memory when dropped.
pub struct SharedSecret(pub(crate) [u8; 32]);

impl SharedSecret {
    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// `==` in constant time
impl PartialEq for SharedSecret {
    fn eq(&self, other: &SharedSecret) -> bool {
        constant_time::equal(&self.0, &other.0) == 1
    }
}

impl Eq for SharedSecret {}

// Wipe when dropped
impl Drop for SharedSecret {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// Never print the secret
impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}
