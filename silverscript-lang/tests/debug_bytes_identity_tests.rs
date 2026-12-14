//! Recording debug info must never change the emitted script: every contract
//! the test suites compile is compiled with and without debug recording, and
//! the ABI artifacts (bytecode included) must match exactly.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use silverscript_abi::ArtifactValue;
use silverscript_lang::ast::{ArrayDim, ContractAst, TypeBase, TypeRef, parse_contract_ast};
use silverscript_lang::compiler::{CompileOptions, compile_contract_ast, compile_to_sil_abi_artifact_with_options};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sil_files(dir: &Path, out: &mut Vec<(String, String)>) {
    let mut entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display())).flatten().collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            sil_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "sil") {
            let source = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            out.push((path.strip_prefix(manifest_dir().parent().unwrap()).unwrap().display().to_string(), source));
        }
    }
}

/// Raw string literals that hold a contract, from the Rust test sources.
fn embedded_contracts(path: &Path, out: &mut Vec<(String, String)>) {
    let text = fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let mut rest = text.as_str();
    let mut index = 0;
    while let Some(start) = rest.find("r#\"") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("\"#") else { break };
        let literal = &after[..end];
        if literal.contains("contract ") && literal.contains("entry ") {
            out.push((format!("{name}#{index}"), literal.to_string()));
        }
        index += 1;
        rest = &after[end + 2..];
    }
}

fn tutorial_contracts(out: &mut Vec<(String, String)>) {
    let markdown = fs::read_to_string(manifest_dir().join("../docs/TUTORIAL.md")).expect("read tutorial");
    let mut in_block = false;
    let mut current = String::new();
    let mut index = 0;
    for line in markdown.lines() {
        if let Some(lang) = line.strip_prefix("```") {
            if in_block {
                in_block = false;
                let snippet = current.trim().to_string();
                let source = if snippet.contains("contract ") {
                    snippet
                } else {
                    format!("pragma silverscript ^0.1.0;\ncontract TutorialSnippet() {{\n    entry main() {{\n{snippet}\n    }}\n}}\n")
                };
                out.push((format!("TUTORIAL.md#{index}"), source));
                index += 1;
            } else if lang.trim() == "javascript" {
                in_block = true;
                current.clear();
            }
            continue;
        }
        if in_block {
            current.push_str(line);
            current.push('\n');
        }
    }
}

fn corpus() -> Vec<(String, String)> {
    let mut out = Vec::new();
    sil_files(&manifest_dir().join("tests"), &mut out);
    sil_files(&manifest_dir().join("std"), &mut out);
    let mut rust_sources = Vec::new();
    for dir in [manifest_dir().join("tests"), manifest_dir().join("../debugger/session/tests")] {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "rs") {
                rust_sources.push(path);
            }
        }
    }
    rust_sources.sort();
    for path in rust_sources {
        embedded_contracts(&path, &mut out);
    }
    tutorial_contracts(&mut out);
    out
}

fn dummy_value(contract: &ContractAst<'_>, type_ref: &TypeRef) -> Option<ArtifactValue> {
    if type_ref.is_array() {
        let length = match type_ref.array_size()? {
            ArrayDim::Fixed(length) => *length,
            ArrayDim::Dynamic => 1,
            _ => return None,
        };
        if type_ref.base == TypeBase::Byte && type_ref.array_dims.len() == 1 {
            return Some(vec![1u8; length].into());
        }
        let element_type = type_ref.array_element_type()?;
        return Some((0..length).map(|_| dummy_value(contract, &element_type)).collect::<Option<Vec<_>>>()?.into());
    }
    Some(match &type_ref.base {
        TypeBase::Int => 3.into(),
        TypeBase::Temporal => (kaspa_txscript::LOCK_TIME_THRESHOLD as i64).into(),
        TypeBase::Bool => true.into(),
        TypeBase::Byte => 1u8.into(),
        TypeBase::String => "s".into(),
        TypeBase::Pubkey => vec![2u8; 32].into(),
        TypeBase::Sig => vec![3u8; 65].into(),
        TypeBase::Datasig => vec![4u8; 64].into(),
        TypeBase::Custom(name) => {
            let item = contract.structs.iter().find(|item| &item.name == name)?;
            let fields = item
                .fields
                .iter()
                .map(|field| Some((field.name.clone(), dummy_value(contract, &field.type_ref)?)))
                .collect::<Option<BTreeMap<_, _>>>()?;
            fields.into()
        }
        TypeBase::Tuple(_) => return None,
    })
}

/// Compiles `source` without and with debug recording under both return
/// modes, and returns the number of successful comparisons.
fn assert_identical(name: &str, source: &str) -> usize {
    let Ok(contract) = parse_contract_ast(source) else { return 0 };
    let Some(args) = contract.params.iter().map(|param| dummy_value(&contract, &param.type_ref)).collect::<Option<Vec<_>>>() else {
        return 0;
    };
    let mut compared = 0;
    for allow_entrypoint_return in [false, true] {
        let plain = CompileOptions { allow_entrypoint_return, record_debug_infos: false };
        let debug = CompileOptions { allow_entrypoint_return, record_debug_infos: true };
        let without = compile_to_sil_abi_artifact_with_options(source, &args, plain);
        let with = compile_to_sil_abi_artifact_with_options(source, &args, debug);
        match (without, with) {
            (Ok(without), Ok(with)) => {
                assert_eq!(
                    serde_json::to_string(&without).unwrap(),
                    serde_json::to_string(&with).unwrap(),
                    "{name}: debug recording changed the artifact (allow_entrypoint_return={allow_entrypoint_return})"
                );
                compared += 1;
            }
            (Err(without), Err(with)) => {
                assert_eq!(without.to_string(), with.to_string(), "{name}: debug recording changed the compile error");
            }
            (without, with) => panic!(
                "{name}: debug recording changed whether the contract compiles: without={:?} with={:?}",
                without.err(),
                with.err()
            ),
        }
    }
    compared
}

#[test]
fn debug_recording_never_changes_the_artifact() {
    let corpus = corpus();
    let mut compared = 0;
    for (name, source) in &corpus {
        compared += assert_identical(name, source);
    }
    assert!(compared >= 600, "only {compared} compilations compared across {} sources", corpus.len());
}

#[test]
fn debug_recording_never_changes_ast_json_bytecode() {
    let dir = manifest_dir().join("tests/ast_json");
    let mut compared = 0;
    for entry in fs::read_dir(&dir).unwrap().flatten() {
        let json = fs::read_to_string(entry.path()).unwrap();
        let ast: ContractAst<'_> = serde_json::from_str(&json).unwrap();
        for allow_entrypoint_return in [false, true] {
            let plain = CompileOptions { allow_entrypoint_return, record_debug_infos: false };
            let debug = CompileOptions { allow_entrypoint_return, record_debug_infos: true };
            match (compile_contract_ast(&ast, &[], plain), compile_contract_ast(&ast, &[], debug)) {
                (Ok(without), Ok(with)) => {
                    assert_eq!(without.bytecode, with.bytecode, "{}", entry.path().display());
                    compared += 1;
                }
                (Err(_), Err(_)) => {}
                _ => panic!("{}: debug recording changed whether the contract compiles", entry.path().display()),
            }
        }
    }
    assert!(compared >= 2);
}
