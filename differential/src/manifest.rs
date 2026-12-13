//! Default constructor arguments for corpus sources that the manifest does not list yet.

use std::collections::BTreeMap;

use silverscript_lang_base::ast::{ArrayDim, ContractAst, TypeBase, TypeRef, parse_contract_ast};

use crate::arg::Arg;
use crate::compilers::{Side, compile};
use crate::corpus::{self, ManifestEntry};

fn default_value(ty: &TypeRef, contract: &ContractAst<'_>, constants: &BTreeMap<String, usize>, depth: usize) -> Arg {
    if depth > 8 {
        return Arg::Int(0);
    }
    if ty.is_array() {
        let len = match ty.array_size() {
            Some(ArrayDim::Fixed(len)) => *len,
            Some(ArrayDim::Constant(name)) => constants.get(name).copied().unwrap_or(1),
            _ => 2,
        };
        if ty.base == TypeBase::Byte && ty.array_dims.len() == 1 {
            // A 32-byte parameter is most often a key hash, so the hash of harness key 0 lets
            // pay-to-key-hash spends be found.
            if len == 32 {
                return Arg::Blake2b(vec![Arg::Pubkey(0)]);
            }
            return Arg::Bytes(vec![0x11; len]);
        }
        let element = ty.array_element_type().expect("array element");
        return Arg::Array((0..len).map(|_| default_value(&element, contract, constants, depth + 1)).collect());
    }
    match &ty.base {
        TypeBase::Int => Arg::Int(2),
        TypeBase::Temporal => Arg::Int(1_000),
        TypeBase::Bool => Arg::Bool(true),
        TypeBase::Byte => Arg::Byte(1),
        TypeBase::String => Arg::Text("a".into()),
        TypeBase::Pubkey => Arg::Pubkey(0),
        TypeBase::Sig => Arg::Bytes(vec![0; 65]),
        TypeBase::Datasig => Arg::Bytes(vec![0; 64]),
        TypeBase::Custom(name) => match contract.structs.iter().find(|s| &s.name == name) {
            Some(spec) => Arg::Object(
                spec.fields
                    .iter()
                    .map(|field| (field.name.clone(), default_value(&field.type_ref, contract, constants, depth + 1)))
                    .collect(),
            ),
            None => Arg::Int(0),
        },
        TypeBase::Tuple(_) => Arg::Int(0),
    }
}

fn constant_sizes(contract: &ContractAst<'_>) -> BTreeMap<String, usize> {
    let mut sizes = BTreeMap::new();
    for constant in &contract.constants {
        if let Ok(value) = serde_json::to_value(&constant.expr)
            && let Some(n) = find_int(&value)
        {
            sizes.insert(constant.name.clone(), n);
        }
    }
    sizes
}

fn find_int(value: &serde_json::Value) -> Option<usize> {
    match value {
        serde_json::Value::Object(map) => {
            map.get("Int").and_then(|v| v.as_u64()).map(|n| n as usize).or_else(|| map.values().find_map(find_int))
        }
        _ => None,
    }
}

/// A manifest record for `id` with type-directed defaults, or `None` if the source does not parse.
pub fn default_entry(id: &str) -> ManifestEntry {
    let source = corpus::read_source(id);
    let Ok(contract) = parse_contract_ast(&source) else {
        return ManifestEntry { id: id.to_string(), ctor: Vec::new(), allow_return: false };
    };
    let constants = constant_sizes(&contract);
    let ctor: Vec<Arg> = contract.params.iter().map(|p| default_value(&p.type_ref, &contract, &constants, 0)).collect();
    let values: Option<Vec<_>> = ctor.iter().map(arg_value).collect();
    let allow_return = values.is_some_and(|values| {
        compile(Side::Old, &source, &values, false).is_err() && compile(Side::Old, &source, &values, true).is_ok()
    });
    ManifestEntry { id: id.to_string(), ctor, allow_return }
}

fn arg_value(arg: &Arg) -> Option<silverscript_abi::ArtifactValue> {
    use silverscript_abi::ArtifactValue as V;
    Some(match arg {
        Arg::Int(v) => V::Int(*v),
        Arg::Bool(v) => V::Bool(*v),
        Arg::Byte(v) => V::Byte(*v),
        Arg::Bytes(v) => V::Bytes(v.clone()),
        Arg::Text(v) => V::Text(v.clone()),
        Arg::Pubkey(n) => V::Bytes(crate::keys::xonly(*n).to_vec()),
        Arg::Blake2b(_) => V::Bytes(vec![0; 32]),
        Arg::Array(items) => V::Array(items.iter().map(arg_value).collect::<Option<_>>()?),
        Arg::Object(fields) => V::Object(fields.iter().map(|(k, v)| Some((k.clone(), arg_value(v)?))).collect::<Option<_>>()?),
        _ => return None,
    })
}

/// The manifest with a default record for every new source and none for removed ones.
pub fn refreshed() -> Vec<ManifestEntry> {
    let existing: BTreeMap<String, ManifestEntry> = if corpus::manifest_path().exists() {
        corpus::read_manifest().into_iter().map(|e| (e.id.clone(), e)).collect()
    } else {
        BTreeMap::new()
    };
    corpus::source_ids().into_iter().map(|id| existing.get(&id).cloned().unwrap_or_else(|| default_entry(&id))).collect()
}
