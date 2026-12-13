mod common;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint, TransactionOutput,
    UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine, parse_script};
use silverscript_abi::{ArtifactValue, SilAbiArtifact};
use silverscript_lang::compiler::CompileOptions;

use common::{bytecode, compile_contract, encode_single_entry_sig_script, single_contract};

fn compile(source: &str) -> SilAbiArtifact {
    compile_contract(source, &[], CompileOptions::default()).expect("compile succeeds")
}

fn run(compiled: &SilAbiArtifact, args: &[ArtifactValue]) -> bool {
    let sigscript = encode_single_entry_sig_script(compiled, args).expect("sigscript builds");
    let script = bytecode(compiled);
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(10_000);
    let input =
        TransactionInput::new(TransactionOutpoint { transaction_id: TransactionId::from_bytes([1u8; 32]), index: 0 }, sigscript, 0, 0);
    let output = TransactionOutput { value: 1000, script_public_key: ScriptPublicKey::new(0, script.into()), covenant: None };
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

fn opcode_count(compiled: &SilAbiArtifact, opcode: u8) -> usize {
    parse_script::<PopulatedTransaction<'static>, SigHashReusedValuesUnsync>(&bytecode(compiled))
        .map(|op| op.expect("compiled bytecode parses"))
        .filter(|op| op.value() == opcode)
        .count()
}

/// The script after the single-entry dispatch prologue and its argument checks, up to the dispatch epilogue.
fn entry_body(compiled: &SilAbiArtifact, prologue: &[u8]) -> Vec<u8> {
    let script = bytecode(compiled);
    let tag = single_contract(compiled).entries.values().next().expect("one entry").dispatch_tag.into_bytes();
    let mut head = ScriptBuilder::new();
    head.add_op(OpDup).unwrap().add_data(&tag).unwrap().add_op(OpEqual).unwrap().add_op(OpIf).unwrap().add_op(OpDrop).unwrap();
    head.add_ops(prologue).unwrap();
    let head = head.drain();
    let tail = [OpElse, OpReturn, OpEndIf];
    assert!(script.starts_with(&head), "unexpected prologue in {}", faster_hex::hex_string(&script));
    assert!(script.ends_with(&tail), "unexpected epilogue in {}", faster_hex::hex_string(&script));
    script[head.len()..script.len() - tail.len()].to_vec()
}

const INT_ARG_CHECK: [u8; 6] = [OpDup, OpSize, Op9, OpLessThan, OpVerify, OpDrop];

#[test]
fn unrolled_loop_index_arithmetic_folds_to_single_pushes() {
    let compiled = compile(
        r#"
        contract Fold() {
            entry main(int x) {
                for (i, 0, 2, 2) {
                    require(x + 8 * i + 512 * i >= 520);
                }
            }
        }
    "#,
    );

    let mut expected = ScriptBuilder::new();
    expected.add_i64(0).unwrap();
    expected.add_op(OpOver).unwrap().add_i64(0).unwrap().add_op(OpAdd).unwrap().add_i64(0).unwrap().add_op(OpAdd).unwrap();
    expected.add_i64(520).unwrap().add_op(OpGreaterThanOrEqual).unwrap().add_op(OpVerify).unwrap().add_op(OpDrop).unwrap();
    expected.add_i64(1).unwrap();
    expected.add_op(OpSwap).unwrap().add_i64(8).unwrap().add_op(OpAdd).unwrap().add_i64(512).unwrap().add_op(OpAdd).unwrap();
    expected.add_i64(520).unwrap().add_op(OpGreaterThanOrEqual).unwrap().add_op(OpVerify).unwrap().add_op(OpDrop).unwrap();
    expected.add_op(OpTrue).unwrap();
    assert_eq!(entry_body(&compiled, &INT_ARG_CHECK), expected.drain());
    assert_eq!(opcode_count(&compiled, OpMul), 0);

    assert!(run(&compiled, &[520.into()]));
    assert!(!run(&compiled, &[519.into()]));
}

#[test]
fn constant_operations_fold_to_the_number_the_opcode_pushes() {
    let compiled = compile(
        r#"
        contract Fold() {
            int constant K = 3 * 4;
            entry main(int x) {
                require(x + -1 == K + 2);
            }
        }
    "#,
    );

    let mut expected = ScriptBuilder::new();
    expected.add_i64(-1).unwrap().add_op(OpAdd).unwrap().add_i64(14).unwrap().add_op(OpNumEqual).unwrap().add_op(OpVerify).unwrap();
    expected.add_op(OpTrue).unwrap();
    assert_eq!(entry_body(&compiled, &INT_ARG_CHECK), expected.drain());
    assert!(run(&compiled, &[15.into()]));
    assert!(!run(&compiled, &[14.into()]));
}

/// The pairs the VM's checked i64 arithmetic treats specially: overflow at both ends, a zero divisor, truncating
/// division and remainder signs, and results that would be `i64::MIN`, which the VM cannot push.
fn boundary_pairs() -> Vec<(i64, i64)> {
    let max = i64::MAX;
    vec![
        (0, 0),
        (1, 0),
        (-1, 0),
        (7, 2),
        (-7, 2),
        (7, -2),
        (-7, -2),
        (max, 1),
        (max, -1),
        (-max, 1),
        (-max, -1),
        (max, max),
        (-max, max),
        (max, 2),
        (-max, 2),
        (4_611_686_018_427_387_904, 2),
        (-4_611_686_018_427_387_904, 2),
        (3_037_000_500, 3_037_000_500),
        (max, -max),
        (-max, -max),
        (127, 1),
        (-128, 1),
        (32_767, 1),
        (16, 1),
        (-16, -1),
    ]
}

fn literal(value: i64) -> String {
    if value < 0 { format!("(-{})", value.unsigned_abs()) } else { value.to_string() }
}

#[test]
fn folded_and_run_time_arithmetic_agree_on_boundary_operands() {
    let runtime = |op: &str| {
        compile(&format!(
            r#"
            contract Runtime() {{
                entry main(int a, int b, int r) {{
                    require(a {op} b == r);
                }}
            }}
        "#
        ))
    };

    for (op, opcode, vm) in [
        ("+", OpAdd, i64::checked_add as fn(i64, i64) -> Option<i64>),
        ("-", OpSub, i64::checked_sub),
        ("*", OpMul, i64::checked_mul),
        ("/", OpDiv, i64::checked_div),
        ("%", OpMod, i64::checked_rem),
    ] {
        let runtime = runtime(op);
        for (a, b) in boundary_pairs() {
            let folded = compile(&format!(
                r#"
                contract Folded() {{
                    entry main(int r) {{
                        require({} {op} {} == r);
                    }}
                }}
            "#,
                literal(a),
                literal(b)
            ));
            let result = vm(a, b).filter(|value| *value != i64::MIN);
            assert_eq!(opcode_count(&folded, opcode), usize::from(result.is_none()), "{a} {op} {b}");
            let near = result.map_or(1, |value| if value > 0 { value - 1 } else { value + 1 });
            for r in [result.unwrap_or(0), near, 0, 1, -1] {
                let expected = run(&runtime, &[a.into(), b.into(), r.into()]);
                assert_eq!(run(&folded, &[r.into()]), expected, "{a} {op} {b} == {r}");
                assert_eq!(expected, result == Some(r), "{a} {op} {b} == {r}");
            }
        }
    }
}

#[test]
fn negation_folds_except_where_the_vm_fails() {
    for (value, folds) in [(1, true), (-1, true), (i64::MAX, true), (0, true)] {
        let compiled = compile(&format!(
            r#"
            contract Neg() {{
                entry main(int r) {{
                    require(-{} == r);
                }}
            }}
        "#,
            literal(value)
        ));
        assert_eq!(opcode_count(&compiled, OpNegate) == 0, folds, "-{value}");
        assert!(run(&compiled, &[(-value).into()]), "-{value}");
        assert!(!run(&compiled, &[value.wrapping_neg().wrapping_add(1).into()]), "-{value}");
    }

    let min_result = compile(
        r#"
        contract Neg() {
            entry main(int r) {
                require(-(-9223372036854775807 - 1) == r);
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&min_result, OpSub), 1);
    assert_eq!(opcode_count(&min_result, OpNegate), 1);
    assert!(!run(&min_result, &[i64::MAX.into()]));
}

#[test]
fn loop_iterations_that_fail_at_run_time_keep_their_opcodes() {
    let overflow = compile(
        r#"
        contract Overflow() {
            entry main(int r) {
                for (i, 0, 2, 2) {
                    require(9223372036854775807 - 1 + i + i > r);
                }
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&overflow, OpAdd), 1, "only the overflowing iteration keeps an add");
    assert!(!run(&overflow, &[0.into()]));

    let fits = compile(
        r#"
        contract Fits() {
            entry main(int r) {
                for (i, 0, 2, 2) {
                    require(9223372036854775807 - 1 + i > r);
                }
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&fits, OpAdd), 0);
    assert!(run(&fits, &[0.into()]));

    let division_by_zero = compile(
        r#"
        contract DivZero() {
            entry main(int r) {
                for (i, 0, 3, 3) {
                    require(8 / (i - 1) != r);
                }
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&division_by_zero, OpDiv), 1, "only the zero divisor keeps a division");
    assert!(!run(&division_by_zero, &[100.into()]));

    let no_zero = compile(
        r#"
        contract NoZero() {
            entry main(int r) {
                for (i, 0, 3, 3) {
                    require(8 / (i + 1) != r);
                }
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&no_zero, OpDiv), 0);
    assert!(run(&no_zero, &[100.into()]));
    assert!(!run(&no_zero, &[4.into()]));
}

#[test]
fn loop_index_reads_outside_constant_operations_stay_reads() {
    let compiled = compile(
        r#"
        contract Reads() {
            entry main(int x) {
                for (i, 0, 3, 3) {
                    require(x * i + (i + 1) * 8 >= i);
                }
            }
        }
    "#,
    );
    assert_eq!(opcode_count(&compiled, OpMul), 3, "x * i stays a run-time product");
    for x in [-9, -8, -1, 0, 1, i64::MAX / 2] {
        let expected = (0..3i64).all(|i| x.checked_mul(i).and_then(|p| p.checked_add((i + 1) * 8)).is_some_and(|v| v >= i));
        assert_eq!(run(&compiled, &[x.into()]), expected, "x = {x}");
    }
}
