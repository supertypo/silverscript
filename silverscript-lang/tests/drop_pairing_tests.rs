mod common;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint, TransactionOutput,
    UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine, parse_script};
use silverscript_abi::{ArtifactValue, SilAbiArtifact};
use silverscript_lang::compiler::CompileOptions;

use common::{bytecode, compile_contract, encode_single_entry_sig_script};

fn compile(source: &str) -> SilAbiArtifact {
    compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds")
}

fn run(compiled: &SilAbiArtifact, args: &[ArtifactValue]) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let sigscript = encode_single_entry_sig_script(compiled, args).expect("sigscript builds");
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(10_000);
    let input =
        TransactionInput::new(TransactionOutpoint { transaction_id: TransactionId::from_bytes([1u8; 32]), index: 0 }, sigscript, 0, 0);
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
    vm.execute()
}

fn opcodes(compiled: &SilAbiArtifact) -> Vec<u8> {
    parse_script::<PopulatedTransaction<'static>, SigHashReusedValuesUnsync>(&bytecode(compiled))
        .map(|op| op.expect("compiled bytecode parses").value())
        .collect()
}

fn ends_with_before_epilogue(compiled: &SilAbiArtifact, tail: &[u8]) -> bool {
    let ops = opcodes(compiled);
    let body = &ops[..ops.len() - 3];
    assert_eq!(&ops[ops.len() - 3..], &[OpElse, OpReturn, OpEndIf]);
    body.ends_with(tail)
}

fn has_adjacent_drops(compiled: &SilAbiArtifact) -> bool {
    opcodes(compiled).windows(2).any(|pair| pair == [OpDrop, OpDrop])
}

fn unused_params_source(count: usize) -> String {
    let params = (0..count).map(|index| format!("int p{index}")).collect::<Vec<_>>().join(", ");
    format!(
        r#"
        contract Unused() {{
            entry main(int r, {params}) {{
                require(r > 0);
            }}
        }}
    "#
    )
}

#[test]
fn entry_cleanup_drops_remaining_values_in_pairs() {
    for (count, tail) in [
        (1, vec![OpVerify, Op2Drop, OpTrue]),
        (2, vec![OpVerify, Op2Drop, OpTrue]),
        (3, vec![OpVerify, Op2Drop, Op2Drop, OpTrue]),
        (4, vec![OpVerify, Op2Drop, Op2Drop, OpTrue]),
        (5, vec![OpVerify, Op2Drop, Op2Drop, Op2Drop, OpTrue]),
    ] {
        let compiled = compile(&unused_params_source(count));
        assert!(ends_with_before_epilogue(&compiled, &tail), "{count} unused params: {:x?}", opcodes(&compiled));
        assert!(!has_adjacent_drops(&compiled), "{count} unused params");
    }
}

#[test]
fn entry_cleanup_keeps_the_verdict_and_a_clean_stack() {
    for count in 0..=9 {
        let compiled = compile(&unused_params_source(count));
        let args = |r: i64| std::iter::once(r.into()).chain((0..count as i64).map(ArtifactValue::from)).collect::<Vec<_>>();
        assert!(run(&compiled, &args(1)).is_ok(), "{count} unused params must accept");
        assert!(run(&compiled, &args(0)).is_err(), "{count} unused params must reject");
        assert!(run(&compiled, &args(-1)).is_err(), "{count} unused params must reject");
    }
}

#[test]
fn block_scope_end_drops_dying_top_values_in_pairs() {
    let compiled = compile(
        r#"
        contract Scope() {
            entry main(int a) {
                {
                    int x = a + 1;
                    int y = a + 2;
                    int z = a + 3;
                    if (a > 5) {
                        require(x + y + z > 18);
                    }
                }
                require(a > 0);
            }
        }
    "#,
    );
    let ops = opcodes(&compiled);
    assert!(ops.windows(3).any(|window| window == [OpEndIf, Op2Drop, OpDrop]), "{ops:x?}");
    assert!(!has_adjacent_drops(&compiled));

    for (a, accepts) in [(i64::MIN + 1, false), (-1, false), (0, false), (1, true), (5, true), (6, true), (1 << 40, true)] {
        assert_eq!(run(&compiled, &[a.into()]).is_ok(), accepts, "a = {a}");
    }
    assert!(run(&compiled, &[(i64::MAX - 3).into()]).is_err(), "x + y overflows inside the scope");
    assert!(run(&compiled, &[(i64::MAX - 2).into()]).is_err(), "a + 3 overflows inside the scope");
}

#[test]
fn scope_end_drop_below_a_surviving_value_is_unchanged() {
    let compiled = compile(
        r#"
        contract Scope() {
            entry main(int a) {
                int keep = a * 2;
                {
                    int x = a + 1;
                    if (a > 5) {
                        require(x > 6);
                    }
                    keep = keep + 1;
                }
                require(keep > 1);
            }
        }
    "#,
    );
    for (a, accepts) in [(-1, false), (0, false), (1, true), (6, true)] {
        assert_eq!(run(&compiled, &[a.into()]).is_ok(), accepts, "a = {a}");
    }
}
