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
