//! Regression tests for stack-slot allocation miscompiles.

mod common;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::units::SigopCount;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;
use silverscript_abi::ArtifactValue;
use silverscript_lang::compiler::CompileOptions;

fn execute_with_sigscript(bytecode: &[u8], sigscript: Vec<u8>) -> Result<(), TxScriptError> {
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(128);
    let input = TransactionInput {
        previous_outpoint: TransactionOutpoint { transaction_id: Default::default(), index: 0 },
        signature_script: sigscript,
        sequence: 0,
        compute_commit: SigopCount(0).into(),
    };
    let tx_outputs =
        vec![TransactionOutput { value: 1000, script_public_key: ScriptPublicKey::new(0, bytecode.to_vec().into()), covenant: None }];
    let tx = Transaction::new(1, vec![input.clone()], tx_outputs, 0, Default::default(), 0, vec![]);
    let utxo_entry = UtxoEntry::new(1000, ScriptPublicKey::new(0, bytecode.to_vec().into()), 0, tx.is_coinbase(), None);
    let populated_tx = PopulatedTransaction::new(&tx, vec![utxo_entry.clone()]);
    let mut vm = TxScriptEngine::from_transaction_input(
        &populated_tx,
        &input,
        0,
        &utxo_entry,
        EngineCtx::new(&sig_cache).with_reused(&reused_values),
        EngineFlags::default(),
    );
    vm.execute()
}

/// Compiles `source` with and without debug recording (which disables homes and
/// last-read consumption) and runs both against `args`.
fn run_both(source: &str, args: &[ArtifactValue]) -> (Result<(), TxScriptError>, Result<(), TxScriptError>) {
    let optimized = common::compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds");
    let debug = common::compile_contract(source, &[], CompileOptions { record_debug_infos: true, ..Default::default() })
        .expect("compile succeeds");
    let run = |artifact| {
        let sigscript = common::encode_single_entry_sig_script(artifact, args).expect("sigscript builds");
        execute_with_sigscript(&common::bytecode(artifact), sigscript)
    };
    (run(&optimized), run(&debug))
}

fn byte_remat_source(comparison: &str) -> String {
    format!(
        r#"
        contract ByteRemat() {{
            entry spend(byte w, int a, int b) {{
                byte z = 0;
                int e = a + 1;
                int f = b + 1;
                require(e + f == 5);
                require(z {comparison} w);
                require(e + f == 5);
                require(z {comparison} w);
                require(e + f == 5);
                require(z {comparison} w);
            }}
        }}
    "#
    )
}

/// A rematerialized `byte` let initialized from an integer literal must re-push 0x00, not the
/// empty array an untyped `0` compiles to, when it is read where no type is expected.
#[test]
fn rematerialized_byte_let_keeps_its_declared_encoding() {
    let zero: Vec<ArtifactValue> = vec![ArtifactValue::Byte(0), 1.into(), 2.into()];

    let equal = byte_remat_source("==");
    let (optimized, debug) = run_both(&equal, &zero);
    assert!(debug.is_ok(), "the unoptimized body accepts w == 0x00: {debug:?}");
    assert!(optimized.is_ok(), "the rematerialized body must accept w == 0x00 too: {optimized:?}");
    let bytecode = common::bytecode(&common::compile_contract(&equal, &[], CompileOptions::default()).unwrap());
    assert!(bytecode.windows(2).filter(|window| *window == [0x01, 0x00]).count() >= 3, "z must be rematerialized at every read");

    let (optimized, debug) = run_both(&byte_remat_source("!="), &zero);
    assert!(debug.is_err(), "the unoptimized body rejects w == 0x00");
    assert!(optimized.is_err(), "the rematerialized body must reject w == 0x00 too");
}

#[test]
fn a_let_whose_initializer_always_fails_is_not_rematerialized() {
    let payout = r#"
        contract Payout() {
            int constant RATE = 0;
            entry spend(int amount, int bonus, int tip, bool emergency) {
                if (amount > 0) {
                    int fee = 10 / RATE;
                    amount = amount - 1;
                    bonus = bonus + 1;
                    tip = tip + 1;
                    if (!emergency) {
                        require(amount > fee);
                    }
                }
                require(bonus + tip > 0);
            }
        }
    "#;
    let (optimized, debug) = run_both(payout, &[1.into(), 1.into(), 1.into(), true.into()]);
    assert!(debug.is_err(), "the unoptimized body divides by zero");
    assert!(optimized.is_err(), "the optimized body must divide by zero too: {optimized:?}");
    let (optimized, debug) = run_both(payout, &[0.into(), 1.into(), 1.into(), true.into()]);
    assert!(debug.is_ok() && optimized.is_ok(), "the branch that skips the division accepts: {debug:?} {optimized:?}");

    let mut fanout =
        String::from("contract C() {\n int constant D = 0;\n entry spend(int b, int a) {\n int z = 7 / D;\n int g = a;\n");
    for i in 0..17 {
        fanout.push_str(&format!(" int f{i} = g + {i};\n"));
    }
    fanout.push_str(" if (b > 5) {\n require(z == 3);\n }\n require(b != 100);\n }\n}\n");
    let (optimized, debug) = run_both(&fanout, &[1.into(), 0.into()]);
    assert!(debug.is_err(), "the unoptimized body divides by zero");
    assert!(optimized.is_err(), "the optimized body must divide by zero too: {optimized:?}");
}

#[test]
fn a_rebind_through_a_builtin_that_reads_its_argument_twice_compiles() {
    let source = r#"
        contract C() {
            entry spend(byte[] u, byte[] s, int a) {
                byte[] x = u;
                x = byte[](templateHash(x, s));
                require(x.length == 32);
                require(a > 0);
            }
        }
    "#;
    let args: Vec<ArtifactValue> = vec![vec![1u8, 2, 3].into(), vec![4u8].into(), 1.into()];
    let (optimized, debug) = run_both(source, &args);
    assert!(debug.is_ok() && optimized.is_ok(), "{debug:?} {optimized:?}");
}

#[test]
fn slot_allocation_never_grows_an_entry() {
    let source = r#"
        contract C() {
            struct Leaf {
                int[2][3] matrix;
                byte[4] code;
            }
            struct Middle {
                Leaf leaf;
                bool[4][2] flags;
            }
            struct Item {
                Middle middle;
                int[2] totals;
            }

            entry main(Item[] items) {
                require(items.length == 1);
            }
        }
    "#;
    let optimized = common::bytecode(&common::compile_contract(source, &[], CompileOptions::default()).unwrap());
    let plain = common::bytecode(
        &common::compile_contract(source, &[], CompileOptions { record_debug_infos: true, ..Default::default() }).unwrap(),
    );
    assert!(optimized.len() <= plain.len(), "optimized {} bytes, plain {} bytes", optimized.len(), plain.len());
    assert!(!optimized.windows(2).any(|w| w == [0x6b, 0x6c]), "a park fetched at once is a no-op");
}
