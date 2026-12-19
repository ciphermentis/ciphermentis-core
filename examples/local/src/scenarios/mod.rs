//! Test-only models of the README workflows. All state and keys are disposable.
//! No service, network, database or long-term storage participates in these tests.

mod account;
mod payload;

use crate::{MESSAGE, RELEASE, SystemRandom, ml, slh};

#[test]
fn release_manifest_requires_both_registered_signatures_on_the_same_bytes() {
    let mut rng = SystemRandom::open().unwrap();
    let (primary, signer) = ml::generate(&mut rng).unwrap();
    let (offline, secondary) = slh::generate(&mut rng).unwrap();
    let a = signer
        .sign_checked(&mut rng, MESSAGE, RELEASE, &primary)
        .unwrap();
    let b = secondary
        .sign_checked(&mut rng, MESSAGE, RELEASE, &offline)
        .unwrap();

    // The simulated consumer gets trusted registrations separately from the release.
    let primary = ml::VerifyingKey::from_bytes(primary.as_bytes()).unwrap();
    let offline = slh::VerifyingKey::from_bytes(offline.as_bytes()).unwrap();
    let accepts = |manifest: &[u8], first: &[u8], second: &[u8]| {
        ml::Signature::from_bytes(first)
            .and_then(|sig| primary.verify(manifest, RELEASE, &sig))
            .is_ok()
            && slh::Signature::from_bytes(second)
                .and_then(|sig| offline.verify(manifest, RELEASE, &sig))
                .is_ok()
    };
    assert!(accepts(MESSAGE, a.as_bytes(), b.as_bytes()));
    assert!(!accepts(MESSAGE, &[], b.as_bytes()));
    assert!(!accepts(MESSAGE, a.as_bytes(), &[]));
    assert!(!accepts(b"changed", a.as_bytes(), b.as_bytes()));
    let next = signer
        .sign_checked(&mut rng, b"v2", RELEASE, &primary)
        .unwrap();
    assert!(!accepts(b"v2", next.as_bytes(), b.as_bytes()));
}
