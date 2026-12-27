//! Test bytes that are the same in every run, marked secret as they are handed out.

use crate::marks::secret;

/// SplitMix64. Only for tests.
pub struct SecretRng(pub u64);

impl SecretRng {
    pub fn fill(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *byte = (z ^ (z >> 31)) as u8;
        }
        secret(dest);
    }
}

impl cm_mlkem::CryptoRng for SecretRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), cm_mlkem::RngError> {
        self.fill(dest);
        Ok(())
    }
}

impl cm_mldsa::CryptoRng for SecretRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), cm_mldsa::RngError> {
        self.fill(dest);
        Ok(())
    }
}

impl cm_slhdsa::CryptoRng for SecretRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), cm_slhdsa::RngError> {
        self.fill(dest);
        Ok(())
    }
}

impl cm_aesgcm::CryptoRng for SecretRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), cm_aesgcm::RngError> {
        self.fill(dest);
        Ok(())
    }
}
