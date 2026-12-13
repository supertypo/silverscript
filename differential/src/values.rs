use std::collections::BTreeMap;

use rand::Rng;
use rand::rngs::StdRng;
use silverscript_abi::{SilAbiArtifact, TypeArtifact};

use crate::arg::Arg;

pub const INT_BOUNDARIES: &[i64] = &[
    0,
    1,
    -1,
    2,
    16,
    17,
    75,
    76,
    127,
    128,
    -127,
    -128,
    255,
    256,
    -255,
    32_767,
    32_768,
    -32_768,
    65_535,
    65_536,
    8_388_607,
    8_388_608,
    2_147_483_647,
    2_147_483_648,
    -2_147_483_647,
    -2_147_483_648,
    4_294_967_295,
    4_294_967_296,
    i64::MAX,
    i64::MIN + 1,
];

pub const BYTE_LENGTHS: &[usize] = &[0, 1, 2, 3, 4, 8, 20, 31, 32, 33, 64, 65, 66, 75, 76, 80, 255, 256, 520, 521];

fn random_bytes(rng: &mut StdRng, len: usize) -> Vec<u8> {
    match rng.gen_range(0..4) {
        0 => vec![0; len],
        1 => vec![0xff; len],
        _ => (0..len).map(|_| rng.r#gen()).collect(),
    }
}

/// A value the contract most plausibly expects: keys and signatures of harness key 0, small numbers.
pub fn plausible(ty: &TypeArtifact, abi: &SilAbiArtifact, variant: usize) -> Arg {
    match ty {
        TypeArtifact::Int | TypeArtifact::Temporal => Arg::Int([0, 1, 2, 10, 1000][variant % 5]),
        TypeArtifact::Bool => Arg::Bool(variant % 2 == 0),
        TypeArtifact::Byte => Arg::Byte([0, 1, 2][variant % 3]),
        TypeArtifact::Bytes => Arg::Bytes(vec![0x01; [1, 32, 0][variant % 3]]),
        TypeArtifact::Text => Arg::Text(["a", "", "hello"][variant % 3].to_string()),
        TypeArtifact::Pubkey => Arg::Pubkey((variant % 3) as u8),
        TypeArtifact::Sig => Arg::Sig((variant % 3) as u8),
        TypeArtifact::Datasig => Arg::Bytes(vec![0; 64]),
        TypeArtifact::FixedBytes { len } => Arg::Bytes(vec![[0u8, 1, 0xff][variant % 3]; *len]),
        TypeArtifact::FixedArray { item, len } => {
            Arg::Array((0..*len).map(|i| plausible(item, abi, variant + i)).collect())
        }
        TypeArtifact::DynamicArray { item } => {
            Arg::Array((0..[1, 0, 2][variant % 3]).map(|i| plausible(item, abi, variant + i)).collect())
        }
        TypeArtifact::Struct { name } => struct_value(abi, name, |field| plausible(field, abi, variant)),
    }
}

/// A boundary or random value of the type, occasionally of the wrong shape.
pub fn random(ty: &TypeArtifact, abi: &SilAbiArtifact, rng: &mut StdRng) -> Arg {
    match ty {
        TypeArtifact::Int | TypeArtifact::Temporal => match rng.gen_range(0..4) {
            0 | 1 => Arg::Int(INT_BOUNDARIES[rng.gen_range(0..INT_BOUNDARIES.len())]),
            2 => Arg::Int(rng.gen_range(-300..300)),
            _ => Arg::Int(rng.r#gen()),
        },
        TypeArtifact::Bool => Arg::Bool(rng.r#gen()),
        TypeArtifact::Byte => Arg::Byte([0, 1, 0x7f, 0x80, 0xff, rng.r#gen()][rng.gen_range(0..6)]),
        TypeArtifact::Bytes => {
            let len = BYTE_LENGTHS[rng.gen_range(0..BYTE_LENGTHS.len())];
            Arg::Bytes(random_bytes(rng, len))
        }
        TypeArtifact::Text => {
            let len = rng.gen_range(0..40);
            Arg::Text((0..len).map(|_| rng.gen_range(b'a'..=b'z') as char).collect())
        }
        TypeArtifact::Pubkey => {
            if rng.gen_bool(0.5) {
                Arg::Pubkey(rng.gen_range(0..3))
            } else {
                Arg::Bytes(random_bytes(rng, 32))
            }
        }
        TypeArtifact::Sig => {
            if rng.gen_bool(0.6) {
                Arg::Sig(rng.gen_range(0..3))
            } else {
                Arg::Bytes(random_bytes(rng, 65))
            }
        }
        TypeArtifact::Datasig => Arg::Bytes(random_bytes(rng, 64)),
        TypeArtifact::FixedBytes { len } => Arg::Bytes(random_bytes(rng, *len)),
        TypeArtifact::FixedArray { item, len } => Arg::Array((0..*len).map(|_| random(item, abi, rng)).collect()),
        TypeArtifact::DynamicArray { item } => {
            let len = [0, 1, 2, 3, 5][rng.gen_range(0..5)];
            Arg::Array((0..len).map(|_| random(item, abi, rng)).collect())
        }
        TypeArtifact::Struct { name } => struct_value(abi, name, |field| random(field, abi, rng)),
    }
}

fn struct_value(abi: &SilAbiArtifact, name: &str, mut value: impl FnMut(&TypeArtifact) -> Arg) -> Arg {
    let Some(spec) = abi.structs.get(name) else {
        return Arg::Object(BTreeMap::new());
    };
    Arg::Object(spec.fields.iter().map(|field| (field.name.clone(), value(&field.ty))).collect())
}
