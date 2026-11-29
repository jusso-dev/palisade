//! Fuzzes the agent's update metadata parsers (#66, #226): the update-root
//! document and the signed manifest, which the agent receives from the
//! server or a mirror. No input may panic. A root opens only when its bytes
//! are the ones the pointer names, and a manifest verifies only under a
//! root whose keys signed it: a root nobody else holds the keys of must
//! refuse every fuzzed manifest.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use palisade_proto::events::Timestamp;
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer, SkewTolerance, SoftwareSigner};
use palisade_proto::update::{SignedManifest, UpdateRoot};

fn root() -> &'static UpdateRoot {
    static ROOT: OnceLock<UpdateRoot> = OnceLock::new();
    ROOT.get_or_init(|| {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(KeyPurpose::UpdateSigning, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        // The pointer of the fixed root: only its exact bytes open.
        let pointer = root().pointer().unwrap();
        if let Ok(opened) = UpdateRoot::open(rest, Some(pointer)) {
            assert_eq!(&opened, root());
        }
        let _ = UpdateRoot::open(rest, None);
    } else if let Ok(signed) = serde_json::from_slice::<SignedManifest>(rest) {
        let now = Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap();
        assert!(signed.verify(root(), now, SkewTolerance::DEFAULT).is_err());
    }
});
