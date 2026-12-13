use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use silverscript_abi::ArtifactValue;

use crate::keys;
use crate::scenario::{Lock, World};
use crate::script;

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&faster_hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        (0..text.len())
            .step_by(2)
            .map(|i| text.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| serde::de::Error::custom(format!("invalid hex `{text}`")))
    }

    fn faster_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// A value whose bytes may depend on the compiler: template data, scripts and signatures are
/// resolved separately for each side.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Arg {
    Int(i64),
    Bool(bool),
    Byte(u8),
    Bytes(#[serde(with = "hex_bytes")] Vec<u8>),
    Text(String),
    Array(Vec<Arg>),
    Object(BTreeMap<String, Arg>),
    /// x-only public key of harness key `n`.
    Pubkey(u8),
    /// Compressed SEC1 public key of harness key `n`.
    EcdsaPubkey(u8),
    /// Schnorr signature by harness key `n` over the spending input, SIGHASH_ALL.
    Sig(u8),
    /// ECDSA signature by harness key `n` over the spending input, SIGHASH_ALL.
    EcdsaSig(u8),
    TemplateHash(String),
    TemplatePrefix(String),
    TemplateSuffix(String),
    PrefixLen(String),
    SuffixLen(String),
    /// The `version ‖ script` bytes of a lock.
    Spk(Box<Lock>),
    Blake2b(Vec<Arg>),
    Blake3(Vec<Arg>),
    Concat(Vec<Arg>),
}

pub trait Signer {
    fn schnorr(&self, key: u8) -> Vec<u8>;
    fn ecdsa(&self, key: u8) -> Vec<u8>;
}

impl Arg {
    pub fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Arg::Bytes(bytes.into())
    }

    pub fn from_value(value: &ArtifactValue) -> Self {
        match value {
            ArtifactValue::Int(v) => Arg::Int(*v),
            ArtifactValue::Bool(v) => Arg::Bool(*v),
            ArtifactValue::Byte(v) => Arg::Byte(*v),
            ArtifactValue::Bytes(v) => Arg::Bytes(v.clone()),
            ArtifactValue::Text(v) => Arg::Text(v.clone()),
            ArtifactValue::Array(items) => Arg::Array(items.iter().map(Arg::from_value).collect()),
            ArtifactValue::Object(fields) => Arg::Object(fields.iter().map(|(k, v)| (k.clone(), Arg::from_value(v))).collect()),
        }
    }

    pub fn contains_signature(&self) -> bool {
        match self {
            Arg::Sig(_) | Arg::EcdsaSig(_) => true,
            Arg::Array(items) | Arg::Blake2b(items) | Arg::Blake3(items) | Arg::Concat(items) => {
                items.iter().any(Arg::contains_signature)
            }
            Arg::Object(fields) => fields.values().any(Arg::contains_signature),
            _ => false,
        }
    }

    /// Whether the resolved bytes can differ between the sides: signatures, and anything taken
    /// from a compiled contract.
    pub fn is_side_dependent(&self) -> bool {
        match self {
            Arg::Sig(_)
            | Arg::EcdsaSig(_)
            | Arg::TemplateHash(_)
            | Arg::TemplatePrefix(_)
            | Arg::TemplateSuffix(_)
            | Arg::PrefixLen(_)
            | Arg::SuffixLen(_)
            | Arg::Spk(_) => true,
            Arg::Array(items) | Arg::Blake2b(items) | Arg::Blake3(items) | Arg::Concat(items) => {
                items.iter().any(Arg::is_side_dependent)
            }
            Arg::Object(fields) => fields.values().any(Arg::is_side_dependent),
            _ => false,
        }
    }

    /// Resolves against one side's compiled contracts. Without a signer, signatures are 65 zero bytes.
    pub fn resolve(&self, world: &World, signer: Option<&dyn Signer>) -> Result<ArtifactValue, String> {
        let contract = |alias: &str| world.contract(alias);
        Ok(match self {
            Arg::Int(v) => ArtifactValue::Int(*v),
            Arg::Bool(v) => ArtifactValue::Bool(*v),
            Arg::Byte(v) => ArtifactValue::Byte(*v),
            Arg::Bytes(v) => ArtifactValue::Bytes(v.clone()),
            Arg::Text(v) => ArtifactValue::Text(v.clone()),
            Arg::Array(items) => ArtifactValue::Array(items.iter().map(|item| item.resolve(world, signer)).collect::<Result<_, _>>()?),
            Arg::Object(fields) => ArtifactValue::Object(
                fields.iter().map(|(k, v)| Ok((k.clone(), v.resolve(world, signer)?))).collect::<Result<_, String>>()?,
            ),
            Arg::Pubkey(n) => ArtifactValue::Bytes(keys::xonly(*n).to_vec()),
            Arg::EcdsaPubkey(n) => ArtifactValue::Bytes(keys::ecdsa_pubkey(*n).to_vec()),
            Arg::Sig(n) => ArtifactValue::Bytes(signer.map_or_else(|| vec![0; 65], |signer| signer.schnorr(*n))),
            Arg::EcdsaSig(n) => ArtifactValue::Bytes(signer.map_or_else(|| vec![0; 65], |signer| signer.ecdsa(*n))),
            Arg::TemplateHash(alias) => ArtifactValue::Bytes(contract(alias)?.template_hash().to_vec()),
            Arg::TemplatePrefix(alias) => ArtifactValue::Bytes(contract(alias)?.prefix().to_vec()),
            Arg::TemplateSuffix(alias) => ArtifactValue::Bytes(contract(alias)?.suffix().to_vec()),
            Arg::PrefixLen(alias) => ArtifactValue::Int(contract(alias)?.prefix().len() as i64),
            Arg::SuffixLen(alias) => ArtifactValue::Int(contract(alias)?.suffix().len() as i64),
            Arg::Spk(lock) => ArtifactValue::Bytes(script::versioned(&world.lock(lock)?.0)),
            Arg::Blake2b(parts) => ArtifactValue::Bytes(script::blake2b(&concat(parts, world)?)),
            Arg::Blake3(parts) => ArtifactValue::Bytes(blake3::hash(&concat(parts, world)?).as_bytes().to_vec()),
            Arg::Concat(parts) => ArtifactValue::Bytes(concat(parts, world)?),
        })
    }

    /// The template aliases this value depends on.
    pub fn dependencies(&self, out: &mut Vec<String>) {
        match self {
            Arg::TemplateHash(alias)
            | Arg::TemplatePrefix(alias)
            | Arg::TemplateSuffix(alias)
            | Arg::PrefixLen(alias)
            | Arg::SuffixLen(alias) => out.push(alias.clone()),
            Arg::Array(items) | Arg::Blake2b(items) | Arg::Blake3(items) | Arg::Concat(items) => {
                items.iter().for_each(|item| item.dependencies(out))
            }
            Arg::Object(fields) => fields.values().for_each(|item| item.dependencies(out)),
            Arg::Spk(lock) => lock.dependencies(out),
            _ => {}
        }
    }
}

fn concat(parts: &[Arg], world: &World) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in parts {
        match part.resolve(world, None)? {
            ArtifactValue::Bytes(bytes) => out.extend(bytes),
            ArtifactValue::Byte(byte) => out.push(byte),
            ArtifactValue::Text(text) => out.extend(text.into_bytes()),
            other => return Err(format!("cannot hash {other:?}")),
        }
    }
    Ok(out)
}
