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

fn snapshot(session: &DebugSession<'_, '_>) -> Result<Snapshot, Box<dyn Error>> {
    Ok(session
        .list_variables()?
        .into_iter()
        .map(|variable| {
            let value = match &variable.value {
                DebugValue::Unknown(_) => None,
                value => Some(format_value(&variable.type_name, value)),
            };
            (variable.name, value)
        })
        .collect())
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
fn source_stops(case: &Case, artifact: &SilDebugArtifact<'_>) -> Result<Vec<(StepKey, Snapshot)>, Box<dyn Error>> {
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
fn instruction_stops(case: &Case, artifact: &SilDebugArtifact<'_>) -> Result<Vec<(StepKey, Snapshot)>, Box<dyn Error>> {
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

fn compare(case: &Case, context: &str, ours: &Snapshot, reference: &Snapshot, tally: &mut Tally) {
    for (name, expected) in reference {
        let Some(expected) = expected else { continue };
        match ours.get(name) {
            Some(Some(actual)) => {
                assert_eq!(actual, expected, "{}: {name} differs from the reference at {context}", case.name);
                tally.available += 1;
            }
            _ => tally.unavailable += 1,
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
    {
        let ours = compile(case, false)?;
        let reference = compile(case, true)?;
        let ours_bytecode = &ours.abi.contracts.values().next().ok_or("no contract")?.compiled.bytecode;
        let reference_bytecode = &reference.abi.contracts.values().next().ok_or("no contract")?.compiled.bytecode;
        if ours_bytecode != reference_bytecode {
            *differing_builds += 1;
        }

        let reference_stops = source_stops(case, &reference)?;
        let our_stops = source_stops(case, &ours)?;
        let reference_by_key: HashMap<StepKey, &Snapshot> = reference_stops.iter().map(|(key, vars)| (*key, vars)).collect();
        let mut visits: HashMap<StepKey, usize> = HashMap::new();
        for (key, _) in &reference_stops {
            *visits.entry(*key).or_default() += 1;
        }
        let mut matched = 0;
        for (key, vars) in &our_stops {
            if visits.get(key) == Some(&1) {
                compare(case, &format!("step {key:?}"), vars, reference_by_key[key], at_stops);
                matched += 1;
            }
        }
        assert!(matched * 2 >= reference_stops.len(), "{}: only {matched} of {} stops line up", case.name, reference_stops.len());

        // Within a step, only values its statement does not assign can be
        // shown, and those equal the values at the step's start.
        for (key, vars) in instruction_stops(case, &ours)? {
            if visits.get(&key) == Some(&1) {
                compare(case, &format!("an instruction of step {key:?}"), &vars, reference_by_key[&key], mid_step);
            }
        }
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
