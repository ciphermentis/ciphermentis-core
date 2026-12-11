//! The SLH-DSA algorithms (FIPS 205), each module one section of the standard.

pub mod address; // ADRS, the hash address (§4.2)
pub mod convert; // toInt and base_2b (§4.4)
pub mod fors; // FORS few-time signatures (§8)
pub mod hashes; // PRF, F, H, Tℓ, PRF_msg and H_msg (§§4.1 and 11)
pub mod hypertree; // the hypertree of XMSS trees (§7)
pub mod merkle; // the authentication-path climb XMSS and FORS share
pub mod params; // the twelve parameter sets (§11)
pub mod slh_dsa; // key generation, signing, verification (§§9–10)
pub mod wots; // WOTS+ one-time signatures (§5)
pub mod xmss; // XMSS Merkle trees (§6)
