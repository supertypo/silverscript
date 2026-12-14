//! Steps each case through the deployed script and through a reference build
//! without alt-stack homes and consume-on-last-read, and requires every
//! variable the debugger shows to match the reference or be unavailable.

#![cfg(feature = "debug-switches")]

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::sync::Mutex;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{EngineCtx, EngineFlags};
use silverscript_abi::{ArtifactValue, encode_contract_entry_sig_script};
use silverscript_debug_artifact::{SilDebugArtifact, compile_contract};
use silverscript_debugger_session::format_value;
use silverscript_debugger_session::session::{DebugEngine, DebugSession, DebugValue};
use silverscript_lang::compiler::CompileOptions;

const REFERENCE_SWITCH: &str = "SILVERSCRIPT_DEBUG_DISABLE_HOMES_AND_LAST_READ";

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct Case {
    name: &'static str,
    source: &'static str,
    ctor: Vec<ArtifactValue>,
    entry: &'static str,
    args: Vec<ArtifactValue>,
}

fn case(name: &'static str, source: &'static str, ctor: Vec<ArtifactValue>, entry: &'static str, args: Vec<ArtifactValue>) -> Case {
    Case { name, source, ctor, entry, args }
}

/// Visible variables at one stop; `None` is an unavailable value.
type Snapshot = BTreeMap<String, Option<String>>;
type StepKey = (u32, u32);
/// What the debugger lists at one stop, and what evaluating each listed name gives.
type Views = (Snapshot, Snapshot);
type Stops = Vec<(StepKey, Views)>;

/// The variables the debugger lists, then the same names through `evaluate_expression`.
fn snapshot(session: &DebugSession<'_, '_>) -> Result<Views, Box<dyn Error>> {
    let listed: Snapshot = session
        .list_variables()?
        .into_iter()
        .map(|variable| {
            let value = match &variable.value {
                DebugValue::Unknown(_) => None,
                value => Some(format_value(&variable.type_name, value)),
            };
            (variable.name, value)
        })
        .collect();
    let evaluated = listed
        .keys()
        .map(|name| (name.clone(), session.evaluate_expression(name).ok().map(|(type_name, value)| format_value(&type_name, &value))))
        .collect();
    Ok((listed, evaluated))
}

fn step_key(session: &DebugSession<'_, '_>) -> Option<StepKey> {
    session.current_step().map(|step| (step.sequence, step.frame_id))
}

fn compile(case: &Case, reference: bool) -> Result<SilDebugArtifact<'static>, Box<dyn Error>> {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if reference {
        // SAFETY: ENV_LOCK serializes every compile in this test binary.
        unsafe { std::env::set_var(REFERENCE_SWITCH, "1") };
    }
    let compiled = compile_contract(case.source, &case.ctor, CompileOptions::default());
    if reference {
        // SAFETY: as above.
        unsafe { std::env::remove_var(REFERENCE_SWITCH) };
    }
    Ok(compiled?)
}

fn with_session<T>(
    case: &Case,
    artifact: &SilDebugArtifact<'_>,
    f: impl FnOnce(&mut DebugSession<'_, '_>) -> Result<T, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    let (contract_name, _) = artifact.abi.contracts.first_key_value().ok_or("no contract")?;
    let sigscript = encode_contract_entry_sig_script(&artifact.abi, contract_name, case.entry, &case.args)?;
    let sig_cache = Cache::new(10_000);
    let reused_values = SigHashReusedValuesUnsync::new();
    let engine = DebugEngine::new(EngineCtx::new(&sig_cache).with_reused(&reused_values), EngineFlags::default());
    let mut session = DebugSession::from_artifact(&sigscript, artifact, contract_name, engine)?;
    f(&mut session)
}

fn assert_accepted(case: &Case, session: &DebugSession<'_, '_>) {
    assert_eq!(session.stack().last().map(String::as_str), Some("01"), "{}: the input must be accepted", case.name);
}

/// Every source stop, in order, with the variables visible there.
fn source_stops(case: &Case, artifact: &SilDebugArtifact<'_>) -> Result<Stops, Box<dyn Error>> {
    with_session(case, artifact, |session| {
        let mut stops = Vec::new();
        if session.run_to_first_executed_statement()?.is_some() {
            loop {
                if let Some(key) = step_key(session) {
                    stops.push((key, snapshot(session)?));
                }
                if session.step_into()?.is_none() {
                    break;
                }
                assert!(stops.len() < 10_000, "{}: runaway stepping", case.name);
            }
        }
        assert_accepted(case, session);
        Ok(stops)
    })
}

/// The variables at every executed instruction, keyed by the step the
/// debugger reports there.
fn instruction_stops(case: &Case, artifact: &SilDebugArtifact<'_>) -> Result<Stops, Box<dyn Error>> {
    with_session(case, artifact, |session| {
        let mut stops = Vec::new();
        if session.run_to_first_executed_statement()?.is_some() {
            loop {
                if let Some(key) = step_key(session) {
                    stops.push((key, snapshot(session)?));
                }
                if session.step_opcode()?.is_none() {
                    break;
                }
            }
        }
        assert_accepted(case, session);
        Ok(stops)
    })
}

#[derive(Default, Debug)]
struct Tally {
    available: usize,
    unavailable: usize,
}

/// Checks one stop of our build against the values the reference allows there: a shown or
/// evaluated value must be one of them, and a name the reference cannot show must not show one.
fn compare(case: &Case, context: &str, ours: &Views, allowed: &[&Snapshot], tally: &mut Tally) {
    let (listed, evaluated) = ours;
    for (name, actual) in listed {
        let expected: Vec<&String> = allowed.iter().filter_map(|reference| reference.get(name).and_then(Option::as_ref)).collect();
        for (how, value) in [("shows", actual), ("evaluates to", evaluated.get(name).unwrap_or(&None))] {
            if let Some(value) = value {
                assert!(
                    expected.contains(&value),
                    "{}: {name} {how} {value} at {context}, where the reference has {expected:?}",
                    case.name
                );
            }
        }
        match actual {
            Some(_) => tally.available += 1,
            None if !expected.is_empty() => tally.unavailable += 1,
            None => {}
        }
    }
}

fn cases() -> Vec<Case> {
    vec![
        case("if_statement", IF_STATEMENT, vec![3.into(), 10.into()], "hello", vec![5.into(), 5.into()]),
        case("console_step", CONSOLE_STEP, vec![], "inspect", vec![2.into(), 3.into()]),
        case("field_math", FIELD_MATH, vec![2.into()], "main", vec![5.into()]),
        case("local_vars", LOCAL_VARS, vec![], "main", vec![3.into()]),
        case("inline_calls", INLINE_CALLS, vec![], "main", vec![3.into()]),
        case("repeat", REPEAT, vec![], "main", vec![0.into()]),
        case("debug_poc", DEBUG_POC, vec![0.into()], "main", vec![0.into(), 0.into()]),
        case("inline_params", INLINE_PARAMS, vec![], "main", vec![4.into()]),
        case("scope_kinds", SCOPE_KINDS, vec![7.into()], "main", vec![3.into()]),
        case("step_visibility", STEP_VISIBILITY, vec![7.into()], "inspect", vec![3.into(), ArtifactValue::Array(vec![4.into()])]),
        case("shifted_bindings", SHIFTED_BINDINGS, vec![], "inspect", vec![3.into(), ArtifactValue::Array(vec![4.into(), 5.into()])]),
        case("structured_state", STRUCTURED_STATE, vec![], "inspect", vec![state(5)]),
        case("inline_structured", INLINE_STRUCTURED, vec![], "inspect", vec![state(5)]),
        case("nested_args", NESTED_ARGS, vec![], "main", vec![0.into()]),
        case("loop_index", LOOP_INDEX, vec![], "main", vec![]),
        case("inline_loop", INLINE_LOOP, vec![], "main", vec![]),
        case("inline_loop_preface", INLINE_LOOP_PREFACE, vec![], "main", vec![]),
        case("debug_stress", DEBUG_STRESS, vec![], "main", vec![]),
        case("complex_assignments", COMPLEX_ASSIGNMENTS, vec![4.into()], "main", vec![2.into()]),
        case("sum_series", SUM_SERIES, vec![4.into()], "main", vec![3.into()]),
        case("alt_fire", ALT_FIRE, vec![], "spend", vec![1.into()]),
        case("remat_fire", REMAT_FIRE, vec![], "spend", vec![5.into()]),
        case("remat_pair_collapse", REMAT_PAIR_COLLAPSE, vec![], "spend", vec![1.into()]),
        case("last_read_fire", LAST_READ_FIRE, vec![], "spend", vec![1.into()]),
        case("region_shared", REGION_SHARED, vec![], "spend", vec![2.into(), 1.into()]),
        case("arm_local_fire", ARM_LOCAL_FIRE, vec![], "spend", vec![2.into(), 1.into()]),
        case("flip_transpose", FLIP_TRANSPOSE, vec![], "spend", vec![1.into()]),
        case("lane_mass", LANE_MASS, vec![], "spend", vec![4.into()]),
        case("parked_params", PARKED_PARAMS, vec![], "inspect", vec![state(3), 4.into(), state(5)]),
        case("mixed_slots", MIXED_SLOTS, vec![2.into()], "spend", vec![3.into(), 4.into(), Pair(1, 6)]),
        case("untaken2_then", UNTAKEN2, vec![], "spend", vec![9.into()]),
        case("untaken2_else", UNTAKEN2, vec![], "spend", vec![1.into()]),
        case("untaken3_then", UNTAKEN3, vec![], "main", vec![9.into()]),
        case("untaken3_else", UNTAKEN3, vec![], "main", vec![1.into()]),
        case("fallback", FALLBACK, vec![], "main", vec![3.into()]),
        case("shadow", SHADOW, vec![], "main", vec![3.into()]),
        case("fallback_loop", FALLBACK_LOOP, vec![], "main", vec![3.into()]),
        case("alt_copy2", ALT_COPY2, vec![], "spend", vec![2.into()]),
        case("alt_copy3", ALT_COPY3, vec![], "spend", vec![2.into()]),
        case("nested_calls", NESTED_CALLS, vec![], "main", vec![]),
        case("sibling_scopes", SIBLING_SCOPES, vec![], "main", vec![]),
        case("untaken_remat_then", UNTAKEN_REMAT, vec![], "spend", vec![9.into()]),
        case("untaken_remat_else", UNTAKEN_REMAT, vec![], "spend", vec![1.into()]),
        case("rebind_in_arm_then", REBIND_IN_ARM, vec![], "spend", vec![5.into(), 1.into()]),
        case("rebind_in_arm_else", REBIND_IN_ARM, vec![], "spend", vec![1.into(), 5.into()]),
        case("rebind_one_arm_taken", REBIND_ONE_ARM, vec![], "spend", vec![5.into(), 1.into()]),
        case("rebind_one_arm_skipped", REBIND_ONE_ARM, vec![], "spend", vec![1.into(), 5.into()]),
        case("alt_in_loop", ALT_IN_LOOP, vec![], "spend", vec![2.into()]),
        case("const_lets", CONST_LETS, vec![4.into()], "spend", vec![2.into()]),
        case("repeat_inline", REPEAT_INLINE, vec![], "spend", vec![2.into()]),
        case("alt_deep", ALT_DEEP, vec![], "spend", vec![2.into(), 3.into()]),
        case("nested_if_tt", NESTED_IF, vec![], "spend", vec![2.into(), 3.into()]),
        case("nested_if_tf", NESTED_IF, vec![], "spend", vec![9.into(), (-2).into()]),
        case("nested_if_f", NESTED_IF, vec![], "spend", vec![(-2).into(), 3.into()]),
        case(
            "struct_consume",
            STRUCT_CONSUME,
            vec![],
            "spend",
            vec![
                BTreeMap::from([("left".to_string(), ArtifactValue::from(2)), ("right".to_string(), ArtifactValue::from(3))]).into(),
                1.into(),
            ],
        ),
        case("array_consume", ARRAY_CONSUME, vec![], "spend", vec![ArtifactValue::Array(vec![4.into(), 5.into()]), 1.into()]),
        case("rebind_in_arm_then2", REBIND_IN_ARM, vec![], "spend", vec![7.into(), 2.into()]),
        case("rebind_deep_arm_t", REBIND_DEEP_ARM, vec![], "spend", vec![7.into(), 2.into()]),
        case("rebind_deep_arm_f", REBIND_DEEP_ARM, vec![], "spend", vec![3.into(), 2.into()]),
        case("inline_in_loop", INLINE_IN_LOOP, vec![], "spend", vec![3.into()]),
        case("remat_shapes", REMAT_SHAPES, vec![7.into(), ArtifactValue::from(vec![9u8, 8u8])], "spend", vec![3.into()]),
        case("alt_arms_t", ALT_ARMS, vec![], "spend", vec![9.into(), 2.into()]),
        case("alt_arms_f", ALT_ARMS, vec![], "spend", vec![1.into(), 5.into()]),
        case("tail_rebind_t", TAIL_REBIND, vec![], "spend", vec![7.into(), 2.into()]),
        case("tail_rebind_f", TAIL_REBIND, vec![], "spend", vec![3.into(), 5.into()]),
        case("alt_copy", ALT_COPY, vec![], "spend", vec![2.into()]),
        case("skipped_arm", SKIPPED_ARM, vec![], "spend", vec![1.into(), 5.into()]),
        case("loop_rebind_arm", LOOP_REBIND_ARM, vec![], "spend", vec![1.into()]),
    ]
}

fn state(amount: i64) -> ArtifactValue {
    BTreeMap::from([("amount".to_string(), amount.into())]).into()
}

#[allow(non_snake_case)]
fn Pair(left: i64, right: i64) -> ArtifactValue {
    BTreeMap::from([("left".to_string(), left.into()), ("right".to_string(), right.into())]).into()
}

#[test]
fn debugger_values_match_a_build_without_homes_and_last_read() -> Result<(), Box<dyn Error>> {
    let mut at_stops = Tally::default();
    let mut mid_step = Tally::default();
    let mut differing_builds = 0;
    let cases = cases();
    for case in &cases {
        check_case(case, &mut at_stops, &mut mid_step, &mut differing_builds).map_err(|err| format!("{}: {err}", case.name))?;
    }

    assert!(differing_builds * 3 >= cases.len() * 2, "homes or last-read change only {differing_builds} of {} cases", cases.len());
    assert!(at_stops.unavailable > 0, "no case exercises a value that homes or last-read remove");
    assert!(at_stops.available * 10 >= (at_stops.available + at_stops.unavailable) * 6, "too few values are available: {at_stops:?}");
    assert!(mid_step.available * 10 >= (mid_step.available + mid_step.unavailable) * 3, "too few values are available: {mid_step:?}");
    Ok(())
}

fn check_case(case: &Case, at_stops: &mut Tally, mid_step: &mut Tally, differing_builds: &mut usize) -> Result<(), Box<dyn Error>> {
    let ours = compile(case, false)?;
    let reference = compile(case, true)?;
    let ours_bytecode = &ours.abi.contracts.values().next().ok_or("no contract")?.compiled.bytecode;
    let reference_bytecode = &reference.abi.contracts.values().next().ok_or("no contract")?.compiled.bytecode;
    if ours_bytecode != reference_bytecode {
        *differing_builds += 1;
    }

    // The k-th visit of a step in our build is the k-th visit in the reference.
    let reference_stops = source_stops(case, &reference)?;
    let our_stops = source_stops(case, &ours)?;
    let mut reference_visits: HashMap<StepKey, Vec<&Snapshot>> = HashMap::new();
    for (key, (listed, _)) in &reference_stops {
        reference_visits.entry(*key).or_default().push(listed);
    }
    // A step whose code the passes removed has no stop in our build.
    let mut visit: HashMap<StepKey, usize> = HashMap::new();
    for (key, vars) in &our_stops {
        let k = visit.entry(*key).or_default();
        let reference = reference_visits.get(key).and_then(|visits| visits.get(*k));
        let reference = reference.unwrap_or_else(|| panic!("{}: visit {k} of step {key:?} has no reference", case.name));
        compare(case, &format!("visit {k} of step {key:?}"), vars, &[reference], at_stops);
        *k += 1;
    }
    assert!(
        our_stops.len() * 10 >= reference_stops.len() * 9,
        "{}: only {} of {} stops line up",
        case.name,
        our_stops.len(),
        reference_stops.len()
    );

    // Within a step, a shown value is one the reference shows somewhere in that step.
    let reference_instructions = instruction_stops(case, &reference)?;
    let mut reference_in_step = reference_visits.clone();
    for (key, (listed, _)) in &reference_instructions {
        reference_in_step.entry(*key).or_default().push(listed);
    }
    for (key, vars) in instruction_stops(case, &ours)? {
        let allowed = reference_in_step.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        compare(case, &format!("an instruction of step {key:?}"), &vars, allowed, mid_step);
    }
    Ok(())
}

const IF_STATEMENT: &str = r#"pragma silverscript ^0.1.0;

contract IfStatement(int x, int y) {
    entry hello(int a, int b) {
        int d = a + b;
        d = d - a;
        if (d == x - 2) {
            int c = d + b;
            d = a + c;
            require(c > d);
        } else {
            require(d == a);
        }
        d = d + a;
        require(d == y);
    }
}
"#;

const CONSOLE_STEP: &str = r#"pragma silverscript ^0.1.0;

contract ConsoleStep() {
    entry inspect(int a, int b) {
        console.log("sum", a + b);
        require(a + b > 0);
    }
}
"#;

const FIELD_MATH: &str = r#"pragma silverscript ^0.1.0;

contract FieldMath(int c) {
    int x = 7;

    entry main(int a) {
        int z = a + x + c;
        require(z > 0);
    }
}
"#;

const LOCAL_VARS: &str = r#"pragma silverscript ^0.1.0;

contract LocalVars() {
    entry main(int a) {
        int x = a + 1;
        x = x + 2;
        require(x > 0);
    }
}
"#;

const INLINE_CALLS: &str = r#"pragma silverscript ^0.1.0;

contract InlineCalls() {
    function addOne(int x) : (int) {
        int y = x + 1;
        return(y);
    }

    entry main(int a) {
        (int b) = addOne(a);
        require(b == a + 1);
    }
}
"#;

const REPEAT: &str = r#"pragma silverscript ^0.1.0;

contract Repeat() {
    function inc(int x) {
        int y = x + 1;
        require(y > 0);
    }

    entry main(int a) {
        inc(a);
        inc(a);
        require(a >= 0);
    }
}
"#;

const DEBUG_POC: &str = r#"pragma silverscript ^0.1.0;

contract DebugPoC(int const) {
    function bump(int x) {
        int y = x + 1;
        require(y > 0);
    }

    function check_pair(int leftInput, int rightInput) {
        int left = leftInput + rightInput;
        int right = left * 2;
        require(right >= left);
    }

    entry main(int a, int b) {
        int seed = a + const;
        check_pair(a, b);
        bump(seed);
        require(seed >= const);
        require(b >= 0);
    }
}
"#;

const INLINE_PARAMS: &str = r#"pragma silverscript ^0.1.0;

contract InlineParams() {
    function add1(int x) : (int) {
        int y = x + 1;
        require(y > 0);
        return(y);
    }

    entry main(int a) {
        int seed = a;
        (int r) = add1(seed);
        require(r > 0);
    }
}
"#;

const SCOPE_KINDS: &str = r#"pragma silverscript ^0.1.0;

contract ScopeKinds(int init_amount) {
    int constant BONUS = 2;

    entry main(int delta) {
        int total = init_amount + delta + BONUS;
        require(total > 0);
    }
}
"#;

const STEP_VISIBILITY: &str = r#"pragma silverscript ^0.1.0;

contract StepVisibility(int init_amount) {
    int constant BONUS = 2;

    function add_bonus(int x) : (int) {
        int y = x + BONUS;
        require(y > x);
        return(y);
    }

    entry inspect(int delta, int[] values) {
        int base = init_amount + values[0];
        (int after) = add_bonus(base + delta);
        require(after > base);
    }
}
"#;

const SHIFTED_BINDINGS: &str = r#"pragma silverscript ^0.1.0;

contract ShiftedBindings() {
    int amount = 11;
    byte[32] owner = byte[32](0x1111111111111111111111111111111111111111111111111111111111111111);

    function add_bonus(int x) : (int) {
        int y = x + 2;
        require(y > x);
        return(y);
    }

    entry inspect(int delta, int[] values) {
        int base = amount + values[0];
        (int after) = add_bonus(base + delta);
        require(after >= amount);
        require(owner == owner);
    }
}
"#;

const STRUCTURED_STATE: &str = r#"pragma silverscript ^0.1.0;

contract StructuredEvalState() {
    int amount = 1;

    entry inspect(State next_state) {
        int bumped = next_state.amount + amount;
        require(bumped > 0);
    }
}
"#;

const INLINE_STRUCTURED: &str = r#"pragma silverscript ^0.1.0;

contract InlineStructuredEval() {
    int amount = 1;

    function inspect_inner(State inner_state) {
        int bumped = inner_state.amount + amount;
        require(bumped > 0);
    }

    entry inspect(State next_state) {
        inspect_inner(next_state);
        require(next_state.amount > amount);
    }
}
"#;

const NESTED_ARGS: &str = r#"pragma silverscript ^0.1.0;

contract NestedArgs() {
    function inner(int x) {
        int y = x + 1;
        require(y > 0);
    }

    function outer(int v) {
        inner(v);
        require(v >= 0);
    }

    entry main(int a) {
        outer(a);
        require(a >= 0);
    }
}
"#;

const LOOP_INDEX: &str = r#"pragma silverscript ^0.1.0;

contract LoopIndex() {
    entry main() {
        int sum = 0;
        for(i,0,2,2){
            sum = sum + i;
        }
        require(sum >= 0);
    }
}
"#;

const INLINE_LOOP: &str = r#"pragma silverscript ^0.1.0;

contract InlineLoop() {
    function walk(int base) {
        int total = base;
        for(i, 0, 2, 2) {
            total = total + i;
        }
        require(total >= base);
    }

    entry main() {
        int alias = 1;
        walk(alias);
        require(alias == 1);
    }
}
"#;

const INLINE_LOOP_PREFACE: &str = r#"pragma silverscript ^0.1.0;

contract InlineLoopPreface() {
    function walk(int threshold) {
        int total = 7;
        int even_acc = 0;
        int odd_acc = 0;
        bool touched_high = false;

        for(i, 0, 2, 2) {
            int current = i;

            if (current % 2 == 0) {
                even_acc = even_acc + current;
            } else if (current > threshold) {
                odd_acc = odd_acc + current;
                touched_high = true;
            } else {
                odd_acc = odd_acc + 1;
            }

            total = total + current;
        }

        require(total >= threshold);
    }

    entry main() {
        int branch_limit = 1;
        walk(branch_limit);
        require(branch_limit == 1);
    }
}
"#;

const DEBUG_STRESS: &str = r#"pragma silverscript ^0.1.0;

contract DebugStress() {
    int constant START = 0;
    int constant MAX_ITERS = 6;
    int seed = 2;
    int baseline = 4;

    struct Pair {
        int left;
        int right;
    }

    struct Stats {
        int total;
        int evens;
        int odds;
        bool touched_high;
    }

    function inspect(Stats snapshot, Pair pair, int threshold) {
        int spread = pair.right - pair.left;

        if (snapshot.touched_high) {
            require(spread >= 0);
        } else if (snapshot.odds > snapshot.evens) {
            require(threshold >= pair.left);
        } else {
            require(snapshot.evens >= 0);
        }

        require(snapshot.total > threshold);
    }

    function walk(Pair pair, int threshold) {
        int total = pair.left + pair.right;
        int even_acc = 0;
        int odd_acc = 0;
        bool touched_high = false;

        for(i, START, MAX_ITERS, MAX_ITERS) {
            int current = pair.left + i;

            if (current % 2 == 0) {
                even_acc = even_acc + current;
            } else if (current > threshold) {
                odd_acc = odd_acc + current;
                touched_high = true;
            } else {
                odd_acc = odd_acc + 1;
            }

            total = total + current;
        }

        Stats snapshot = Stats {
            total: total,
            evens: even_acc,
            odds: odd_acc,
            touched_high: touched_high
        };

        inspect(snapshot, pair, threshold);
        require(snapshot.total >= pair.left + pair.right);
    }

    entry main() {
        Pair start = Pair {left: seed, right: seed + 3};
        Pair alias = start;
        int branch_limit = baseline + 2;

        if (alias.right > 0) {
            branch_limit = alias.right;
        } else if (alias.right == branch_limit) {
            branch_limit = branch_limit + 1;
        } else {
            branch_limit = branch_limit + 2;
        }

        walk(alias, branch_limit);

        require(alias.left == seed);
        require(alias.right == seed + 3);
    }
}
"#;

const COMPLEX_ASSIGNMENTS: &str = include_str!("../../../silverscript-lang/tests/examples/complex_assignments.sil");

const SUM_SERIES: &str = include_str!("../../../silverscript-lang/tests/examples/sum_series.sil");

const ALT_FIRE: &str = r#"
    contract AltFire() {
        entry spend(int a) {
            int w = a * 6;
            int p = a + 1;
            int q = a + 3;
            require(w == p + q);
            int x = a * 6;
            int r = a + 1;
            int s = a + 2;
            require(x == r + s + a);
        }
    }
"#;

const REMAT_FIRE: &str = r#"
    contract RematFire() {
        entry spend(int a) {
            int k = 7;
            int p = a + 1;
            int q = a + 2;
            int r = a + 3;
            require(p + k == a + 8);
            require(q + r + k == a + 17);
        }
    }
"#;

const REMAT_PAIR_COLLAPSE: &str = r#"
    contract RematPairCollapse() {
        entry spend(int a) {
            int k = 0;
            int c = a + 1;
            require(k > -1);
            require(k < c);
            require(c == a + 1);
        }
    }
"#;

const LAST_READ_FIRE: &str = r#"
    contract LastReadFire() {
        entry spend(int a) {
            int acc = 0;
            {
                int u = a + 1;
                int v = a + 2;
                acc = acc + u + v;
                acc = acc + u - v;
            }
            require(acc == 2 * a + 2);
            require(a < 10);
        }
    }
"#;

const REGION_SHARED: &str = r#"
    contract RegionShared() {
        entry spend(int a, int b) {
            int shared = a + b;
            if (a > b) {
                require(shared == a - b + 2 * b);
            } else {
                require(shared == b - a + 2 * a);
            }
        }
    }
"#;

const ARM_LOCAL_FIRE: &str = r#"
    contract ArmLocalFire() {
        entry spend(int a, int b) {
            if (a > b) {
                int t = a * 2;
                require(t == a + a);
                require(t < 1000);
            }
            require(a != b);
        }
    }
"#;

const FLIP_TRANSPOSE: &str = r#"
    contract FlipTranspose() {
        entry spend(int a) {
            int x = a + 1;
            int q = a + 2;
            int y = a + 3;
            int z = a + 4;
            require(z != a);
            require(x + y == 2 * a + 4);
            require(a < 5);
        }
    }
"#;

const LANE_MASS: &str = r#"
    contract LaneMass() {
        entry spend(int a) {
            int acc = 0;
            for (i, 0, 3, 3) {
                int u = a + i;
                int v = a * i;
                acc = acc + u + v;
            }
            require(acc == (a + 0) + (a * 0) + (a + 1) + (a * 1) + (a + 2) + (a * 2));
        }
    }
"#;

const PARKED_PARAMS: &str = r#"
    contract ParkedParams() {
        int amount = 1;

        entry inspect(State s1, int extra, State s2) {
            int w = s1.amount + extra + s2.amount;
            require(w > amount * 2);
        }
    }
"#;

const MIXED_SLOTS: &str = r#"
    contract MixedSlots(int bias) {
        struct Pair {
            int left;
            int right;
        }

        function scale(int value, Pair bounds) : (int) {
            int width = bounds.right - bounds.left;
            int scaled = value * width;
            require(scaled >= value);
            return(scaled);
        }

        entry spend(int a, int b, Pair bounds) {
            int k = 3;
            int sum = a + b;
            int diff = b - a;
            (int scaled) = scale(sum, bounds);
            int once = diff + bias;
            if (scaled > k) {
                int spare = scaled - k;
                require(spare > 0);
            } else {
                require(once > 0);
            }
            require(scaled == sum * (bounds.right - bounds.left));
            require(once + k > 0);
        }
    }
"#;

const ALT_ARMS: &str = r#"
contract AltArms() {
    entry spend(int a, int b) {
        int w = a * 7;
        int p = a + 1;
        int q = b + 2;
        if (p > q) {
            int d = p - q;
            require(d + w > 0);
        } else {
            int e = q - p;
            require(e >= 0);
            require(w == a * 7);
        }
        require(p + q > 0);
    }
}
"#;

const ALT_COPY: &str = r#"
contract AltCopy() {
    entry spend(int a) {
        int w0 = a * 7;
        int w1 = a * 3;
        int w2 = a * 5;
        int p = a + 1;
        int q = a + 2;
        int r = a + 4;
        require(w2 > p + q + r - 100);
        require(w2 == p + q + r + 2 * a - 7);
        require(w1 == a * 3);
        require(w0 == a * 7);
    }
}
"#;

const ALT_COPY2: &str = r#"
contract AltCopy2() {
    entry spend(int a) {
        int w0 = a * 7;
        int w1 = a * 3;
        int p = a + 1;
        int q = a + 2;
        int r = a + 4;
        require(w1 > p + q + r - 100);
        require(p + q + r == 3 * a + 7);
        require(w1 == a * 3);
        require(w0 == a * 7);
    }
}
"#;

const ALT_COPY3: &str = r#"
contract AltCopy3() {
    entry spend(int a) {
        int wz = a * 11;
        int w0 = a * 7;
        int w1 = a * 3;
        int v0 = a + 0;
        int v1 = a + 1;
        int v2 = a + 2;
        int v3 = a + 3;
        int v4 = a + 4;
        int v5 = a + 5;
        int v6 = a + 6;
        int v7 = a + 7;
        int v8 = a + 8;
        int v9 = a + 9;
        int v10 = a + 10;
        int v11 = a + 11;
        int v12 = a + 12;
        int v13 = a + 13;
        int v14 = a + 14;
        int v15 = a + 15;
        int v16 = a + 16;
        int v17 = a + 17;
        require(w1 > a - 100);
        require(v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + v11 + v12 + v13 + v14 + v15 + v16 + v17 == 18 * a + 153);
        require(w1 == a * 3);
        require(w0 == a * 7);
        require(wz == a * 11);
    }
}
"#;

const ALT_DEEP: &str = r#"
contract AltDeep() {
    entry spend(int a, int b) {
        int w1 = a * 3;
        int w2 = b * 5;
        int p = a + 1;
        int q = b + 2;
        int r = a + b;
        require(p + q + r > 0);
        int s = p * q;
        require(s >= 0);
        require(w2 == b * 5);
        require(w1 == a * 3);
    }
}
"#;

const ALT_IN_LOOP: &str = r#"
contract AltInLoop() {
    entry spend(int a) {
        int acc = 0;
        int w = a * 6;
        for (i, 0, 3, 3) {
            int p = a + i;
            int q = p * 2;
            acc = acc + q;
            require(q >= p);
        }
        require(w == a * 6);
        require(acc > 0 - 100);
    }
}
"#;

const ARRAY_CONSUME: &str = r#"
contract ArrayConsume() {
    entry spend(int[] vs, int k) {
        int first = vs[0] + k;
        int second = vs[1];
        require(first + second > 0);
        require(vs.length == 2);
        require(k > 0);
    }
}
"#;

const CONST_LETS: &str = r#"
contract ConstLets(int c) {
    int constant K = 5;
    int constant L = K;
    entry spend(int a) {
        int k = K;
        int l = L;
        int n = -3;
        bool f = !true;
        byte[2] bs = byte[_](0x0102);
        int m = 7;
        int p = a + 1;
        require(p + k + l + n + m == a + 15);
        require(!f);
        require(bs.length == 2);
        require(m == 7);
        require(k == 5);
    }
}
"#;

const FALLBACK: &str = r#"
contract Fallback() {
    entry main(int a) {
        {
            int t = 7;
            require(t == 7);
        }
        {
            int t = a + 1;
            require(t > 0);
            require(a < 100);
        }
        require(a >= 0);
    }
}
"#;

const FALLBACK_LOOP: &str = r#"
contract FallbackLoop() {
    entry main(int a) {
        for (i, 0, 2, 2) {
            int t = a + i;
            require(t > 0);
            require(a < 100);
        }
        require(a >= 0);
    }
}
"#;

const INLINE_IN_LOOP: &str = r#"
contract InlineInLoop() {
    function step(int v, int k) : (int) {
        int lim = 9;
        int w = v * k;
        require(w + lim >= v);
        return(w + 1);
    }
    entry spend(int a) {
        int acc = a;
        int keep = a + 100;
        for (i, 0, 3, 3) {
            (int n) = step(acc, i + 2);
            acc = n;
        }
        require(acc > 0);
        require(keep == a + 100);
    }
}
"#;

const LOOP_REBIND_ARM: &str = r#"
contract LoopRebindArm() {
    entry spend(int a) {
        int acc = 0;
        int odd = 0;
        int w = a + 9;
        for (i, 0, 4, 4) {
            int cur = i + a;
            if (cur % 2 == 0) {
                acc = acc + cur;
            } else {
                odd = odd + 1;
            }
        }
        require(acc + odd >= 0);
        require(w == a + 9);
    }
}
"#;

const NESTED_CALLS: &str = r#"
        contract NestedCalls() {
            function increment(int value) : int {
                require(value >= 0);
                return value + 1;
            }

            function pair(int value) : (int, int) {
                return(value, value + 1);
            }

            entry main() {
                increment(increment(increment(1)));
                require(increment(increment(1)) == 3);
                (int value) = increment(increment(1));
                require(value == 3);
                (int first, int second) = pair(pair(1).1);
                require(first == 2);
                require(second == 3);
                require(pair(pair(1).1).1 == 3);
                pair(pair(1).0);
            }
        }
    "#;

const NESTED_IF: &str = r#"
contract NestedIf() {
    entry spend(int a, int b) {
        int u = a + b;
        int v = a - b;
        if (a > 0) {
            int t = u * 2;
            if (b > 0) {
                int t2 = t + v;
                require(t2 > 0);
            } else {
                require(t > 0);
            }
            require(u > 0);
        } else {
            require(v != 7);
        }
        require(a + b == u);
    }
}
"#;

const REBIND_DEEP_ARM: &str = r#"
contract RebindDeepArm() {
    entry spend(int a, int b) {
        int x = a + 1;
        int y = b + 2;
        int z = a * b;
        int t = a - b;
        if (a > b) {
            x = x + 10;
            require(x > t);
        }
        require(z + t > 0);
        require(x + y > 0);
        require(y < 1000);
        require(x < 1000);
    }
}
"#;

const REBIND_IN_ARM: &str = r#"
contract RebindInArm() {
    entry spend(int a, int b) {
        int x = a + 1;
        int y = b + 2;
        int z = a + b;
        if (a > b) {
            x = x + 10;
            require(x > 0);
        } else {
            y = y + 20;
            require(y > 0);
        }
        require(x + y + z > 0);
        require(z < 1000);
    }
}
"#;

const REBIND_ONE_ARM: &str = r#"
contract RebindOneArm() {
    entry spend(int a, int b) {
        int x = a + 1;
        int y = b + 2;
        int z = a * b;
        if (a > b) {
            y = y + 10;
        }
        require(x + y + z > 0);
        require(x < 1000);
        require(y < 1000);
    }
}
"#;

const REMAT_SHAPES: &str = r#"
contract RematShapes(int c, byte[2] tag) {
    int constant K = 5;
    struct Pair {
        int left;
        int right;
    }
    Pair constant DP = Pair {left: 4, right: 6};
    function f(int v) : (int) {
        int k = 3;
        int u = v + 1;
        require(u > k - 100);
        return(u + k);
    }
    function g(int v) : (int) {
        int k = 4;
        require(v > k - 100);
        return(v + k);
    }
    entry spend(int a) {
        int[3] arr = int[_]{1, 2, 3};
        Pair p = Pair {left: 1, right: 2};
        Pair dp = DP;
        int cc = c;
        byte[2] tt = tag;
        int big = 9223372036854775807;
        (int r1) = f(a);
        (int r2) = g(r1);
        require(arr.length == 3);
        require(arr[1] + p.left + p.right + cc + K == 15 + c - 7 + 2);
        require(tt == tag);
        require(dp.right - dp.left == 2);
        require(r2 > big - big);
    }
}
"#;

const REPEAT_INLINE: &str = r#"
contract RepeatInline() {
    function inc(int x) : (int) {
        int y = x + 1;
        int z = y * 2;
        require(z > y);
        return(z);
    }
    entry spend(int a) {
        (int r1) = inc(a);
        (int r2) = inc(r1);
        int s = r1 + r2;
        require(s > a);
        require(a >= 0);
    }
}
"#;

const SHADOW: &str = r#"
contract Shadow() {
    function f(int x) : (int) {
        int y = x * 2;
        require(y > 0);
        require(y < 1000);
        return(y);
    }
    entry main(int a) {
        int x = a + 100;
        (int r) = f(a);
        require(r + x > 0);
        require(x > 0);
    }
}
"#;

const SIBLING_SCOPES: &str = r#"
        contract SiblingScopes() {
            entry main() {
                if (true) {
                    int value = 1;
                    require(value == 1);
                } else {
                    int value = 2;
                    require(value == 2);
                }

                {
                    int temporary = 3;
                    require(temporary == 3);
                }
                {
                    int temporary = 4;
                    require(temporary == 4);
                }

                for (i, 0, 1, 1) {
                    require(i == 0);
                }
                for (i, 0, 1, 1) {
                    require(i == 0);
                }
            }
        }
    "#;

const SKIPPED_ARM: &str = r#"
contract SkippedArm() {
    entry spend(int a, int b) {
        int u = a + b;
        int keep = a * 2;
        if (a > b) {
            int t = u * 3;
            require(t > keep);
        }
        require(keep > 0);
    }
}
"#;

const STRUCT_CONSUME: &str = r#"
contract StructConsume() {
    struct Pair {
        int left;
        int right;
    }
    entry spend(Pair p, int k) {
        int l = p.left + k;
        Pair q = p;
        int r = q.right * 2;
        require(l + r > 0);
        require(q.left == p.left);
        require(k >= 0);
    }
}
"#;

const TAIL_REBIND: &str = r#"
contract TailRebind() {
    entry spend(int a, int b) {
        int x = a + 1;
        int y = b + 2;
        int z = a * b;
        if (a > b) {
            require(z > 0);
            x = x + 10;
        }
        for (i, 0, 3, 3) {
            require(y > i - 100);
            x = x + i;
        }
        {
            int m = z + 1;
            y = y + m;
        }
        require(x + y + z > 0);
        require(x < 1000);
        require(y < 1000);
        require(z < 1000);
    }
}
"#;

const UNTAKEN2: &str = r#"
contract Untaken2() {
    entry spend(int a) {
        int w = a + 1;
        if (a > 5) {
            int value = 1;
            require(value + w > 0);
        } else {
            int value = 2;
            require(value + w > 0);
        }
        require(w < 100);
    }
}
"#;

const UNTAKEN3: &str = r#"
contract Untaken3() {
    entry main(int a) {
        if (a > 5) {
            int value = 1;
            require(value == 1);
        } else {
            require(a < 6);
            int value = 2;
            require(value == 2);
        }
        {
            int temporary = 3;
            require(temporary == 3);
        }
    }
}
"#;

const UNTAKEN_REMAT: &str = r#"
contract UntakenRemat() {
    entry spend(int a) {
        int w = a + 1;
        if (a > 5) {
            int v = 1;
            require(v + w > 0);
        } else {
            require(w > 0);
            int v = 2;
            require(v + w < 100);
        }
        require(w < 100);
    }
}
"#;
