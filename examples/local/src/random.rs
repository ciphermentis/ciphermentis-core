//! One operating system source for the four existing CryptoRng traits.

use std::fs::File;
use std::io::{self, Read};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("This example requires the macOS or Linux kernel random device.");

pub(crate) struct SystemRandom(File);

impl SystemRandom {
    pub(crate) fn open() -> io::Result<Self> {
        File::open("/dev/random").map(Self)
    }
}

macro_rules! implement_rng {
    ($name:ident) => {
        impl $name::CryptoRng for SystemRandom {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), $name::RngError> {
                self.0.read_exact(dest).map_err(|_| $name::RngError)
            }
        }
    };
}

implement_rng!(cm_mldsa);
implement_rng!(cm_mlkem);
implement_rng!(cm_aesgcm);
implement_rng!(cm_slhdsa);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_random_reads_stop_all_four_key_generators() {
        let mut unavailable = SystemRandom(File::open("/dev/null").unwrap());
        assert!(matches!(
            cm_mldsa::ml_dsa_65::generate(&mut unavailable),
            Err(cm_mldsa::Error::RandomGeneration)
        ));
        assert!(matches!(
            cm_mlkem::ml_kem_768::generate(&mut unavailable),
            Err(cm_mlkem::Error::RandomGeneration)
        ));
        assert!(matches!(
            cm_aesgcm::aes_256_gcm::generate(&mut unavailable),
            Err(cm_aesgcm::Error::RandomGeneration)
        ));
        assert!(matches!(
            cm_slhdsa::slh_dsa_sha2_192s::generate(&mut unavailable),
            Err(cm_slhdsa::Error::RandomGeneration)
        ));
    }
}
