use secp256k1::{Keypair, Secp256k1, SecretKey};

/// Deterministic harness key `n`.
pub fn keypair(n: u8) -> Keypair {
    let secret = SecretKey::from_slice(&[n.wrapping_add(1); 32]).expect("valid secret key");
    Keypair::from_secret_key(&Secp256k1::new(), &secret)
}

pub fn xonly(n: u8) -> [u8; 32] {
    keypair(n).x_only_public_key().0.serialize()
}

pub fn ecdsa_pubkey(n: u8) -> [u8; 33] {
    keypair(n).public_key().serialize()
}
