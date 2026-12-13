mod common;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint, TransactionOutput,
    UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine, serialize_i64};
use silverscript_abi::SilAbiArtifact;
use silverscript_lang::compiler::CompileOptions;

use common::{bytecode, compile_contract, single_contract};

fn compile(source: &str) -> SilAbiArtifact {
    compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds")
}

fn dispatch_tag(compiled: &SilAbiArtifact) -> Vec<u8> {
    single_contract(compiled).entries.values().next().expect("one entry").dispatch_tag.into_bytes().to_vec()
}

/// Runs the entry with raw argument pushes, so a spender can push payloads the ABI encoder would refuse.
fn run_raw(compiled: &SilAbiArtifact, pushes: &[&[u8]]) -> bool {
    let mut sigscript = ScriptBuilder::new();
    for push in pushes {
        sigscript.add_data(push).unwrap();
    }
    sigscript.add_data(&dispatch_tag(compiled)).unwrap();
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(10_000);
    let input = TransactionInput::new(
        TransactionOutpoint { transaction_id: TransactionId::from_bytes([1u8; 32]), index: 0 },
        sigscript.drain(),
        0,
        0,
    );
    let output =
        TransactionOutput { value: 1000, script_public_key: ScriptPublicKey::new(0, bytecode(compiled).into()), covenant: None };
    let tx = Transaction::new(1, vec![input.clone()], vec![output.clone()], 0, Default::default(), 0, vec![]);
    let utxo_entry = UtxoEntry::new(output.value, output.script_public_key.clone(), 0, false, None);
    let populated_tx = PopulatedTransaction::new(&tx, vec![utxo_entry.clone()]);
    let mut vm = TxScriptEngine::from_transaction_input(
        &populated_tx,
        &input,
        0,
        &utxo_entry,
        EngineCtx::new(&sig_cache).with_reused(&reused_values),
        EngineFlags::default(),
    );
    vm.execute().is_ok()
}

fn prologue(compiled: &SilAbiArtifact) -> Vec<u8> {
    let mut head = ScriptBuilder::new();
    head.add_op(OpDup).unwrap().add_data(&dispatch_tag(compiled)).unwrap().add_op(OpEqual).unwrap().add_op(OpIf).unwrap();
    head.add_op(OpDrop).unwrap();
    head.drain()
}

fn number(value: i64) -> Vec<u8> {
    serialize_i64(value, None).expect("serializes").to_vec()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

const BYTES_SOURCE: &str = r#"
    contract Bytes() {
        entry main(byte[] data, int n) {
            require(data.length == n);
        }
    }
"#;

#[test]
fn dynamic_byte_array_argument_has_no_shape_check() {
    let compiled = compile(BYTES_SOURCE);
    let mut expected = ScriptBuilder::new();
    expected.add_ops(&prologue(&compiled)).unwrap();
    expected.add_ops(&[OpDup, OpSize, Op9, OpLessThan, OpVerify, OpDrop]).unwrap();
    expected.add_ops(&[OpSwap, OpSize, OpSwap, OpDrop, Op1, OpDiv, OpSwap, OpNumEqual, OpVerify, OpTrue]).unwrap();
    expected.add_ops(&[OpElse, OpReturn, OpEndIf]).unwrap();
    assert_eq!(bytecode(&compiled), expected.drain());
}

#[test]
fn dynamic_byte_array_argument_accepts_every_length() {
    let compiled = compile(BYTES_SOURCE);
    for len in [0usize, 1, 2, 3, 75, 76, 255, 256, 520, 65_536, 100_000] {
        let data = vec![0xa5; len];
        assert!(run_raw(&compiled, &[&data, &number(len as i64)]), "length {len} must be accepted");
        assert!(!run_raw(&compiled, &[&data, &number(len as i64 + 1)]), "length {len} must not match {}", len + 1);
    }
}

#[test]
fn wider_element_arrays_keep_their_shape_check() {
    for (element, size) in [("byte[2]", 2i64), ("int", 8), ("pubkey", 32), ("byte[3]", 3)] {
        let compiled = compile(&format!(
            r#"
            contract Elements() {{
                entry main({element}[] values) {{
                    require(values.length >= 0);
                }}
            }}
        "#
        ));
        let check = ScriptBuilder::new().add_op(OpSize).unwrap().add_i64(size).unwrap().add_op(OpMod).unwrap().drain();
        assert!(contains(&bytecode(&compiled), &check), "{element}[] must keep its OP_MOD shape check");
        assert!(contains(&bytecode(&compiled), &[Op0, OpNumEqualVerify]), "{element}[] must keep its OP_MOD shape check");

        let size = size as usize;
        for len in [0, size, 2 * size] {
            assert!(run_raw(&compiled, &[&vec![0x02; len]]), "{element}[] payload of {len} bytes must be accepted");
        }
        for len in [1, size + 1, 2 * size - 1] {
            assert!(!run_raw(&compiled, &[&vec![0x02; len]]), "{element}[] payload of {len} bytes must be rejected");
        }
    }
}

#[test]
fn struct_array_with_byte_leaf_keeps_its_cardinality_check() {
    let compiled = compile(
        r#"
        contract Items() {
            struct Item {
                int number;
                byte tag;
            }

            entry main(Item[] items) {
                require(items.length == 2);
                require(items[1].tag == byte(9));
            }
        }
    "#,
    );
    assert!(!contains(&bytecode(&compiled), &[OpSize, OpDup, Op1, OpMod]), "a one-byte leaf needs no shape check");

    let numbers = [7u8, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0];
    assert!(run_raw(&compiled, &[&numbers, &[4, 9]]));
    assert!(!run_raw(&compiled, &[&numbers, &[4, 8]]));
    assert!(!run_raw(&compiled, &[&numbers, &[4]]), "one tag for two numbers must be rejected");
    assert!(!run_raw(&compiled, &[&numbers, &[4, 9, 9]]), "three tags for two numbers must be rejected");
    assert!(!run_raw(&compiled, &[&numbers[..15], &[4, 9]]), "a misaligned number leaf must be rejected");
}
