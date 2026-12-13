use std::collections::BTreeMap;

use kaspa_consensus_core::tx::Transaction;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use silverscript_abi::TypeArtifact;

use crate::arg::Arg;
use crate::baseline::Baseline;
use crate::compilers::Side;
use crate::corpus::Corpus;
use crate::exec::{Run, Verdict, execute};
use crate::guard;
use crate::mutate;
use crate::oracle;
use crate::scenario::{COV_A, CompileCache, Concrete, InputSpec, Lock, OutputSpec, Scenario, Tamper, Unlock, World, concretize};
use crate::seeds;
use crate::values;

#[derive(Clone, Debug)]
pub struct Config {
    pub seed: u64,
    /// Random-argument cases per entry.
    pub cases: usize,
    /// Mutated cases per valid seed.
    pub mutations: usize,
    /// Plausible-argument attempts per entry when searching for a valid seed.
    pub search: usize,
}

impl Config {
    /// `DIFF_SEED` picks the random stream; `DIFF_SCALE` multiplies every case count.
    pub fn from_env() -> Self {
        let seed = std::env::var("DIFF_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5eed);
        let scale: usize = std::env::var("DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
        Config { seed, cases: 8 * scale, mutations: 24 * scale, search: 24 + 12 * scale.min(8) }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Counts {
    pub accept: usize,
    pub reject: usize,
    pub resource: usize,
    pub sanctioned: usize,
    pub mismatch: usize,
    pub unbuildable: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SeedMetric {
    pub scenario: String,
    pub old_units: u64,
    pub new_units: u64,
    pub old_peak_stack: usize,
    pub new_peak_stack: usize,
    pub sigscript_len: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EntryReport {
    pub counts: Counts,
    pub seeds: Vec<SeedMetric>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MismatchReport {
    pub contract: String,
    pub entry: String,
    pub scenario: String,
    pub old: String,
    pub new: String,
    pub detail: String,
    pub repro: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ContractReport {
    pub id: String,
    pub compile: String,
    pub old_bytes: usize,
    pub new_bytes: usize,
    pub reads_foreign_state: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub compile_error: String,
    pub entries: BTreeMap<String, EntryReport>,
    pub mismatches: Vec<MismatchReport>,
    pub seed_failures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Class {
    Accept,
    Reject,
    Resource,
    Sanctioned,
    Unbuildable,
    Mismatch(String),
}

pub struct CaseResult {
    pub class: Class,
    pub runs: Option<(Run, Run)>,
    pub concrete: Option<(Concrete, Concrete)>,
}

fn verdict_text(run: &Run) -> String {
    match &run.verdict {
        Verdict::Accept => format!("accept (units {}, peak stack {})", run.units, run.peak_stack),
        Verdict::Reject(e) => format!("reject {e}"),
        Verdict::Resource(e) => format!("resource limit {e}"),
        Verdict::Invalid(e) => format!("unbuildable {e}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn describe_tx(tx: &Transaction, utxos: &[kaspa_consensus_core::tx::UtxoEntry], subject: usize) -> String {
    let mut out = format!("subject input {subject}, lock_time {}\n", tx.lock_time);
    for (i, (input, utxo)) in tx.inputs.iter().zip(utxos).enumerate() {
        out += &format!(
            "  in {i}: value {} cov {:?} seq {} spk {} sigscript {}\n",
            utxo.amount,
            utxo.covenant_id,
            input.sequence,
            hex(utxo.script_public_key.script()),
            hex(&input.signature_script)
        );
    }
    for (k, output) in tx.outputs.iter().enumerate() {
        out +=
            &format!("  out {k}: value {} cov {:?} spk {}\n", output.value, output.covenant, hex(output.script_public_key.script()));
    }
    out
}

pub fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf29ce484222325u64, |hash, byte| (hash ^ byte as u64).wrapping_mul(0x100000001b3))
}

pub struct Harness<'a> {
    pub corpus: &'a Corpus,
    pub config: Config,
    pub baseline: &'a Baseline,
    pub cache: CompileCache,
}

/// The shapes of the synthetic transaction an entry is tried against.
pub const SHAPES: usize = 6;

pub fn auto_scenario(id: &str, entry: &str, args: Vec<Arg>, shape: usize) -> Scenario {
    let call = Unlock::Call { entry: entry.to_string(), args };
    let me = || Lock::instance("self");
    let base = Scenario::new(format!("auto/{entry}/shape{shape}")).contract("self", id, None);
    match shape % SHAPES {
        0 => base
            .input(InputSpec::new(me(), call).covenant(COV_A))
            .input(InputSpec::new(me(), Unlock::Redeem).covenant(COV_A))
            .input(InputSpec::new(Lock::OpTrue, Unlock::Empty))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A))
            .output(OutputSpec::new(Lock::OpTrue, 5_000)),
        1 => base.input(InputSpec::new(me(), call).covenant(COV_A)).output(OutputSpec::new(me(), 10_000).bound(0, COV_A)),
        2 => base
            .input(InputSpec::new(Lock::OpTrue, Unlock::Empty))
            .input(InputSpec::new(me(), call).covenant(COV_A))
            .input(InputSpec::new(me(), Unlock::Redeem).covenant(COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(1, COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(1, COV_A))
            .subject(1),
        3 => base.input(InputSpec::new(me(), call)).output(OutputSpec::new(Lock::OpTrue, 5_000)),
        4 => base
            .input(InputSpec::new(me(), Unlock::Redeem).covenant(COV_A))
            .input(InputSpec::new(me(), call).covenant(COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A))
            .subject(1),
        _ => base
            .input(InputSpec::new(me(), call).covenant(COV_A))
            .input(InputSpec::new(me(), Unlock::Redeem).covenant(COV_A))
            .input(InputSpec::new(me(), Unlock::Redeem).covenant(COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A))
            .output(OutputSpec::new(me(), 10_000).bound(0, COV_A)),
    }
}

impl<'a> Harness<'a> {
    pub fn new(corpus: &'a Corpus, config: Config, baseline: &'a Baseline) -> Self {
        Self { corpus, config, baseline, cache: CompileCache::default() }
    }

    fn worlds(&mut self, scn: &Scenario) -> [Result<World, String>; 2] {
        Side::BOTH.map(|side| World::build(side, self.corpus, &scn.contracts, &mut self.cache))
    }

    /// Runs one scenario on both sides and classifies the pair.
    pub fn run_case(&mut self, scn: &Scenario, exempt: bool) -> CaseResult {
        let [old_world, new_world] = self.worlds(scn);
        let (old_world, new_world) = match (old_world, new_world) {
            (Ok(o), Ok(n)) => (o, n),
            (Err(_), Err(_)) => return CaseResult { class: Class::Unbuildable, runs: None, concrete: None },
            (o, n) => {
                let detail = format!("contract build differs: old {:?} new {:?}", o.err(), n.err());
                return CaseResult { class: Class::Mismatch(detail), runs: None, concrete: None };
            }
        };
        let (old_case, new_case) = match (concretize(scn, &old_world), concretize(scn, &new_world)) {
            (Ok(o), Ok(n)) => (o, n),
            (Err(_), Err(_)) => return CaseResult { class: Class::Unbuildable, runs: None, concrete: None },
            (o, n) => {
                let detail = format!("transaction build differs: old {:?} new {:?}", o.as_ref().err(), n.as_ref().err());
                // Only the ABI's signature script size limit may legitimately split the sides, and
                // only in the new script's favour.
                let class = match (&o, &n) {
                    (Err(e), Ok(_)) if e.contains("exceeding the consensus limit") => Class::Resource,
                    _ => Class::Mismatch(detail),
                };
                return CaseResult { class, runs: None, concrete: None };
            }
        };
        let side_dependent = scn.inputs[scn.subject].unlock_args().is_some_and(|args| args.iter().any(Arg::is_side_dependent));
        if !side_dependent && let Some(detail) = argument_divergence(&old_case, &new_case) {
            return CaseResult { class: Class::Mismatch(detail), runs: None, concrete: Some((old_case, new_case)) };
        }
        let old = execute(&old_case, false);
        let new = execute(&new_case, false);
        let class = match (&old.verdict, &new.verdict) {
            (Verdict::Accept, Verdict::Accept) => {
                if !exempt && (new.units > old.units || new.peak_stack > old.peak_stack) {
                    Class::Mismatch(format!(
                        "new costs more: units {} -> {}, peak stack {} -> {}",
                        old.units, new.units, old.peak_stack, new.peak_stack
                    ))
                } else {
                    Class::Accept
                }
            }
            (Verdict::Accept, Verdict::Resource(_)) => Class::Mismatch("new hits a resource limit the old script stays within".into()),
            (Verdict::Reject(_), Verdict::Resource(_)) => {
                Class::Mismatch("new hits a resource limit where the old script rejects within its limits".into())
            }
            (Verdict::Resource(_), _) => Class::Resource,
            (Verdict::Reject(_), Verdict::Reject(_)) => Class::Reject,
            (Verdict::Accept, Verdict::Reject(_)) if self.self_sized(scn) && self.accepts_once_completed_by_new(scn) => Class::Accept,
            // A size argument that the oracle did not complete is valid for one side at most.
            (Verdict::Accept, Verdict::Reject(_)) | (Verdict::Reject(_), Verdict::Accept) if self.self_sized(scn) => {
                Class::Unbuildable
            }
            (Verdict::Reject(_), Verdict::Accept) => Class::Mismatch("new accepts what old rejects".into()),
            (Verdict::Accept, Verdict::Reject(_)) => match guard::classify(scn, [&old_world, &new_world], [&old_case, &new_case]) {
                Ok(()) => Class::Sanctioned,
                Err(why) => Class::Mismatch(format!("new rejects what old accepts; not the framing guard: {why}")),
            },
            (Verdict::Invalid(_), _) | (_, Verdict::Invalid(_)) => Class::Unbuildable,
        };
        CaseResult { class, runs: Some((old, new)), concrete: Some((old_case, new_case)) }
    }

    /// A contract that reads its own size takes arguments that only one side's script satisfies.
    fn self_sized(&self, scn: &Scenario) -> bool {
        scn.contracts.iter().any(|(_, c)| self.corpus.get(&c.source).is_ok_and(|e| e.source.contains("this.bytecodeSize")))
    }

    /// Completes the scenario against the new script, which must then accept at no greater cost
    /// than the old one did.
    fn accepts_once_completed_by_new(&mut self, scn: &Scenario) -> bool {
        let next = self.complete_on(Side::New, scn.clone(), 3);
        if format!("{next:?}") == format!("{scn:?}") {
            return false;
        }
        let Ok(world) = World::build(Side::New, self.corpus, &next.contracts, &mut self.cache) else {
            return false;
        };
        let Ok(old_world) = World::build(Side::Old, self.corpus, &scn.contracts, &mut self.cache) else {
            return false;
        };
        let (Ok(new_case), Ok(old_case)) = (concretize(&next, &world), concretize(scn, &old_world)) else {
            return false;
        };
        let (new, old) = (execute(&new_case, false), execute(&old_case, false));
        new.verdict.is_accept() && new.units <= old.units && new.peak_stack <= old.peak_stack
    }

    /// Lets the old script complete covenant outputs it expects, a few rounds at most.
    fn complete(&mut self, scn: Scenario, rounds: usize) -> Scenario {
        self.complete_on(Side::Old, scn, rounds)
    }

    fn complete_on(&mut self, side: Side, mut scn: Scenario, rounds: usize) -> Scenario {
        for _ in 0..rounds {
            let Ok(world) = World::build(side, self.corpus, &scn.contracts, &mut self.cache) else {
                return scn;
            };
            let Ok(case) = concretize(&scn, &world) else {
                return scn;
            };
            let run = execute(&case, true);
            if std::env::var_os("DIFF_TRACE").is_some() {
                eprintln!("{} {:?}\n{}", scn.name, run.verdict, run.trace[run.trace.len().saturating_sub(4)..].join("\n"));
            }
            if run.verdict.is_accept() {
                return scn;
            }
            match oracle::complete(&scn, &world, &case, &run) {
                Some(next) => scn = next,
                None => return scn,
            }
        }
        scn
    }

    fn record(&self, report: &mut ContractReport, entry: &str, scn: &Scenario, result: &CaseResult) {
        if std::env::var_os("DIFF_VERBOSE").is_some() {
            let runs = result.runs.as_ref().map(|(o, n)| (verdict_text(o), verdict_text(n)));
            eprintln!("{} {entry} {}: {:?} {runs:?}", report.id, scn.name, result.class);
        }
        let counts = &mut report.entries.entry(entry.to_string()).or_default().counts;
        match &result.class {
            Class::Accept => counts.accept += 1,
            Class::Reject => counts.reject += 1,
            Class::Resource => counts.resource += 1,
            Class::Sanctioned => counts.sanctioned += 1,
            Class::Unbuildable => counts.unbuildable += 1,
            Class::Mismatch(detail) => {
                counts.mismatch += 1;
                let (old, new) = result.runs.as_ref().map_or(("-".into(), "-".into()), |(o, n)| (verdict_text(o), verdict_text(n)));
                let repro = match &result.concrete {
                    Some((o, n)) => format!(
                        "{scn:#?}\nold tx: {}\nnew tx: {}",
                        describe_tx(&o.tx, &o.utxos, o.subject),
                        describe_tx(&n.tx, &n.utxos, n.subject)
                    ),
                    None => format!("{scn:#?}"),
                };
                report.mismatches.push(MismatchReport {
                    contract: report.id.clone(),
                    entry: entry.to_string(),
                    scenario: scn.name.clone(),
                    old,
                    new,
                    detail: detail.clone(),
                    repro,
                });
            }
        }
    }

    fn seed_metric(scn: &Scenario, result: &CaseResult) -> Option<SeedMetric> {
        let (old, new) = result.runs.as_ref()?;
        let (old_case, _) = result.concrete.as_ref()?;
        (old.verdict.is_accept() && new.verdict.is_accept()).then(|| SeedMetric {
            scenario: scn.name.clone(),
            old_units: old.units,
            new_units: new.units,
            old_peak_stack: old.peak_stack,
            new_peak_stack: new.peak_stack,
            sigscript_len: old_case.tx.inputs[old_case.subject].signature_script.len(),
        })
    }

    /// Every tamper of every foreign contract input of a seed, with the executed input's arguments
    /// then completed toward what the old script reads, so that forged reads can be accepted by it.
    fn guard_sweep(&mut self, report: &mut ContractReport, entry: &str, seed: &Scenario, exempt: bool, cost: usize) {
        let Ok(world) = World::build(Side::Old, self.corpus, &seed.contracts, &mut self.cache) else {
            return;
        };
        for (j, input) in seed.inputs.iter().enumerate() {
            let Lock::Instance { contract, .. } = &input.lock else { continue };
            if j == seed.subject || matches!(input.unlock, Unlock::Empty) {
                continue;
            }
            let pushes = world.contract(contract).map_or(0, |c| c.state_pushes().len()).min(6);
            let mut tampers = vec![Tamper::Prepend(0x00), Tamper::SpkMismatch];
            for widen in 0..pushes {
                for narrow in 0..pushes {
                    if widen != narrow {
                        tampers.push(Tamper::Reframe { widen, narrow });
                    }
                }
            }
            for tamper in tampers.into_iter().take((32 / cost).max(6)) {
                let mut scn = seed.clone();
                scn.name = format!("{} | guard sweep: input {j} {tamper:?}", seed.name);
                scn.inputs[j].tamper = Some(tamper);
                let scn = self.complete(scn, 3);
                let result = self.run_case(&scn, exempt);
                self.record(report, entry, &scn, &result);
            }
        }
    }

    pub fn run_contract(&mut self, id: &str) -> ContractReport {
        let entry = self.corpus.get(id).expect("corpus entry").clone();
        let mut report = ContractReport { id: id.to_string(), ..Default::default() };
        let mut rng = StdRng::seed_from_u64(self.config.seed ^ fnv(id));

        let probe = Scenario::new("compile").contract("self", id, None);
        let [old_world, new_world] = self.worlds(&probe);
        let (old_world, new_world) = match (old_world, new_world) {
            (Ok(o), Ok(n)) => (o, n),
            (Err(o), Err(_)) => {
                report.compile = "rejected by both".into();
                report.compile_error = o;
                return report;
            }
            (Ok(o), Err(err)) if is_guard_refusal(&o, &err) => {
                report.compile = "refused by the guard".into();
                report.reads_foreign_state = true;
                report.old_bytes = o.contract("self").map_or(0, |c| c.bytecode().len());
                return report;
            }
            (o, n) => {
                report.compile = "differs".into();
                report.mismatches.push(MismatchReport {
                    contract: id.to_string(),
                    entry: String::new(),
                    scenario: "compile".into(),
                    old: format!("{:?}", o.err()),
                    new: format!("{:?}", n.err()),
                    detail: "compile verdict differs".into(),
                    repro: entry.source.clone(),
                });
                return report;
            }
        };
        report.compile = "ok".into();
        let (old_c, new_c) = (old_world.contract("self").unwrap(), new_world.contract("self").unwrap());
        let exempt = old_c.reads_foreign_state();
        report.reads_foreign_state = exempt;
        report.old_bytes = old_c.bytecode().len();
        report.new_bytes = new_c.bytecode().len();
        let entries: Vec<String> = old_c.contract().entries.keys().cloned().collect();
        let new_entries: Vec<String> = new_c.contract().entries.keys().cloned().collect();
        if entries != new_entries || old_c.contract().entries != new_c.contract().entries {
            report.mismatches.push(MismatchReport {
                contract: id.to_string(),
                entry: String::new(),
                scenario: "abi".into(),
                old: format!("{entries:?}"),
                new: format!("{new_entries:?}"),
                detail: "entry ABI differs".into(),
                repro: String::new(),
            });
        }
        if let Some(detail) = self.baseline.check_bytes(id, exempt, report.old_bytes, report.new_bytes) {
            report.mismatches.push(MismatchReport {
                contract: id.to_string(),
                entry: String::new(),
                scenario: "static size".into(),
                old: report.old_bytes.to_string(),
                new: report.new_bytes.to_string(),
                detail,
                repro: String::new(),
            });
        }
        let abi = old_c.abi.clone();
        // Large scripts run slowly on the unoptimised engine, so they get proportionally fewer cases.
        let cost = (report.old_bytes / 2_000).max(1);
        let fields = old_c.contract().runtime_state.fields.clone();
        let initial =
            Arg::Object(old_c.initial_state().unwrap_or_default().iter().map(|(k, v)| (k.clone(), Arg::from_value(v))).collect());
        let params: BTreeMap<String, Vec<TypeArtifact>> =
            entries.iter().map(|e| (e.clone(), old_c.entry_params(e).unwrap_or_default())).collect();
        drop(old_world);
        drop(new_world);

        let mut valid: BTreeMap<String, Vec<Scenario>> = BTreeMap::new();
        for seed in seeds::seeds(id) {
            let Some((_, entry_name)) = seed.subject_call() else {
                report.seed_failures.push(format!("{}: seed has no subject call", seed.name));
                continue;
            };
            let entry_name = entry_name.to_string();
            let result = self.run_case(&seed, exempt);
            self.record(&mut report, &entry_name, &seed, &result);
            match result.class {
                Class::Accept => {
                    if let Some(metric) = Self::seed_metric(&seed, &result) {
                        if let Some(detail) = self.baseline.check_seed(id, exempt, &metric) {
                            self.record(
                                &mut report,
                                &entry_name,
                                &seed,
                                &CaseResult { class: Class::Mismatch(detail), runs: result.runs.clone(), concrete: None },
                            );
                        }
                        report.entries.entry(entry_name.clone()).or_default().seeds.push(metric);
                    }
                    valid.entry(entry_name).or_default().push(seed);
                }
                Class::Mismatch(_) => {}
                other => report.seed_failures.push(format!("{}: seed is not accepted by both ({other:?})", seed.name)),
            }
        }

        for entry_name in &entries {
            let types = &params[entry_name];
            let have_seed = valid.get(entry_name).is_some_and(|v| !v.is_empty());
            if !have_seed {
                for attempt in 0..self.config.search {
                    let variant = attempt / SHAPES;
                    let args = types.iter().map(|ty| values::plausible(ty, &abi, variant)).collect();
                    let mut scn = auto_scenario(id, entry_name, args, attempt);
                    // Covenant declarations take the next states as arguments; the shape's outputs
                    // carry the constructor state, so pass that once per bound output.
                    let bound = scn.outputs.iter().filter(|o| o.covenant.is_some()).count();
                    if let Some(args) = scn.subject_args_mut() {
                        for (arg, ty) in args.iter_mut().zip(types) {
                            match ty {
                                TypeArtifact::Struct { name } if name == "State" => *arg = initial.clone(),
                                TypeArtifact::DynamicArray { item } if matches!(&**item, TypeArtifact::Struct { name } if name == "State") =>
                                {
                                    *arg = Arg::Array(vec![initial.clone(); if variant.is_multiple_of(2) { bound } else { 1 }]);
                                }
                                _ => {}
                            }
                        }
                    }
                    if variant > 0 {
                        for (k, input) in scn.inputs.iter_mut().enumerate() {
                            if let Lock::Instance { state, .. } = &mut input.lock {
                                for field in &fields {
                                    state.insert(field.name.clone(), values::plausible(&field.ty, &abi, variant + k));
                                }
                            }
                        }
                    }
                    let scn = self.complete(scn, 3);
                    let result = self.run_case(&scn, exempt);
                    self.record(&mut report, entry_name, &scn, &result);
                    if result.class == Class::Accept {
                        if let Some(metric) = Self::seed_metric(&scn, &result) {
                            report.entries.entry(entry_name.clone()).or_default().seeds.push(metric);
                        }
                        valid.entry(entry_name.clone()).or_default().push(scn);
                        break;
                    }
                }
            }
            for case in 0..(self.config.cases / cost).max(2) {
                let args = types.iter().map(|ty| values::random(ty, &abi, &mut rng)).collect();
                let mut scn = auto_scenario(id, entry_name, args, rng.gen_range(0..SHAPES));
                scn.name = format!("random/{entry_name}/{case}");
                let result = self.run_case(&scn, exempt);
                self.record(&mut report, entry_name, &scn, &result);
            }
            let seeds_for_entry = valid.get(entry_name).cloned().unwrap_or_default();
            for seed in &seeds_for_entry {
                self.guard_sweep(&mut report, entry_name, seed, exempt, cost);
            }
            for seed in &seeds_for_entry {
                let Ok(old_world) = World::build(Side::Old, self.corpus, &seed.contracts, &mut self.cache) else {
                    continue;
                };
                for case in 0..(self.config.mutations / cost).max(6) {
                    let mut scn = seed.clone();
                    let mut labels = Vec::new();
                    for _ in 0..rng.gen_range(1..=3) {
                        if let Some(label) = mutate::mutate(&mut scn, &old_world, &mut rng) {
                            labels.push(label);
                        }
                    }
                    if labels.is_empty() {
                        continue;
                    }
                    scn.name = format!("{} | mutation {case}: {}", seed.name, labels.join(", "));
                    let result = self.run_case(&scn, exempt);
                    self.record(&mut report, entry_name, &scn, &result);
                }
            }
        }
        report
    }
}

/// The new compiler refuses the read forms that would lower to reads without the framing guard.
/// Only that refusal, of a contract whose old script does read another input's state, is sanctioned.
pub const GUARD_REFUSAL: &str = "readInputState must be assigned to a struct variable or destructured directly";

fn is_guard_refusal(old: &World, new_err: &str) -> bool {
    new_err.ends_with(GUARD_REFUSAL) && old.contract("self").is_ok_and(|c| c.reads_foreign_state())
}

/// The two encodings of side-independent arguments must be byte-identical: both ABI crates are 1.0.2.
fn argument_divergence(old: &Concrete, new: &Concrete) -> Option<String> {
    let strip = |case: &Concrete| -> Vec<u8> {
        let script = &case.tx.inputs[case.subject].signature_script;
        match crate::script::pushes(script) {
            Some(chunks) if !chunks.is_empty() => chunks[..chunks.len() - 1].iter().flat_map(|c| c.raw.clone()).collect(),
            _ => script.clone(),
        }
    };
    let (a, b) = (strip(old), strip(new));
    (a != b).then(|| format!("argument encodings differ: old {} new {}", hex(&a), hex(&b)))
}
