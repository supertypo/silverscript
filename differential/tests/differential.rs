use std::path::PathBuf;

use silverscript_differential::baseline::Baseline;
use silverscript_differential::corpus::{self, Corpus};
use silverscript_differential::harness::Config;
use silverscript_differential::{manifest, report, run_all};

fn report_dir() -> PathBuf {
    std::env::var_os("DIFF_REPORT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("differential"))
}

#[test]
fn lockfile_resolves_the_base_compiler_from_crates_io() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).expect("read Cargo.lock");
    let packages: Vec<&str> = lock.split("[[package]]").filter(|p| p.contains("name = \"silverscript-lang\"\n")).collect();
    assert_eq!(packages.len(), 2, "expected the workspace and the crates.io silverscript-lang");
    let registry: Vec<&&str> =
        packages.iter().filter(|p| p.contains("source = \"registry+https://github.com/rust-lang/crates.io-index\"")).collect();
    assert_eq!(registry.len(), 1, "exactly one silverscript-lang must come from crates.io");
    assert!(registry[0].contains("version = \"1.0.2\""));
    assert!(registry[0].contains("silverscript-abi 1.0.2 (registry+"), "the base must use the crates.io ABI crate");
}

#[test]
fn manifest_lists_every_corpus_source() {
    if std::env::var_os("DIFF_BLESS_CORPUS").is_some() {
        let entries = manifest::refreshed();
        std::fs::write(corpus::manifest_path(), serde_json::to_string_pretty(&entries).unwrap() + "\n").unwrap();
    }
    let listed: Vec<String> = corpus::read_manifest().into_iter().map(|e| e.id).collect();
    assert_eq!(listed, corpus::source_ids(), "run with DIFF_BLESS_CORPUS=1 to refresh fixtures/corpus.json");
}

#[test]
fn differential() {
    let corpus = Corpus::load();
    let config = Config::from_env();
    let blessing = std::env::var_os("DIFF_BLESS_GUARD").is_some();
    let mut baseline = Baseline::load();
    baseline.blessing = blessing;
    let filter = std::env::var("DIFF_FILTER").ok();
    let reports = run_all(&corpus, &config, &baseline, filter.as_deref());
    let dir = report_dir();
    report::write(&dir, &reports);
    if blessing {
        let mut merged = Baseline::load();
        merged.contracts.retain(|id, _| !reports.iter().any(|r| &r.id == id));
        merged.contracts.extend(Baseline::from_reports(&reports).contracts);
        merged.save();
    }
    let totals = report::totals(&reports);
    println!("{}", serde_json::to_string_pretty(&totals).unwrap());
    println!("report: {}", dir.display());
    assert_eq!(totals.cases.mismatch, 0, "mismatches; see {}", dir.join("differential-report.md").display());
    assert_eq!(totals.seed_failures, 0, "seed failures; see {}", dir.join("differential-report.md").display());
}

#[test]
fn guard_classification_needs_a_forged_foreign_input() {
    use silverscript_differential::compilers::Side;
    use silverscript_differential::exec::{Verdict, execute};
    use silverscript_differential::guard;
    use silverscript_differential::scenario::{CompileCache, Tamper, World, concretize};
    use silverscript_differential::seeds;

    let corpus = Corpus::load();
    let mut cache = CompileCache::default();
    let honest = seeds::seeds("harness/plain_reader").into_iter().find(|s| s.name == "seed/peer").expect("peer seed");
    let worlds = Side::BOTH.map(|side| World::build(side, &corpus, &honest.contracts, &mut cache).expect("world"));
    for tamper in [None, Some(Tamper::SpkMismatch), Some(Tamper::Prepend(0))] {
        let mut scn = honest.clone();
        scn.inputs[1].tamper = tamper.clone();
        let cases = [0, 1].map(|k| concretize(&scn, &worlds[k]).expect("concretize"));
        let verdicts = [0, 1].map(|k| execute(&cases[k], false).verdict);
        let classified = guard::classify(&scn, [&worlds[0], &worlds[1]], [&cases[0], &cases[1]]);
        assert!(matches!(verdicts[0], Verdict::Accept), "{tamper:?}: old must accept");
        match tamper {
            None => {
                assert!(matches!(verdicts[1], Verdict::Accept));
                assert!(classified.is_err(), "an honest spend must not be classified as a guard rejection");
            }
            Some(_) => {
                assert!(matches!(verdicts[1], Verdict::Reject(_)), "{tamper:?}: new must reject");
                assert!(classified.is_ok(), "{tamper:?}: {classified:?}");
            }
        }
    }
}

/// Debug recording never changes the script: every corpus contract that compiles has the same
/// bytes with and without it, on both sides.
#[test]
fn debug_recording_never_changes_the_script() {
    use silverscript_differential::compilers::{Side, compile_with_debug};
    use silverscript_differential::scenario::{CompileCache, ContractInst, World};

    let corpus = Corpus::load();
    let mut cache = CompileCache::default();
    let mut compared = 0;
    let mut differ = Vec::new();
    for (id, entry) in &corpus.entries {
        let inst = vec![("self".to_string(), ContractInst { source: id.clone(), ctor: None })];
        for side in Side::BOTH {
            let Ok(world) = World::build(side, &corpus, &inst, &mut cache) else { continue };
            let plain = world.contract("self").expect("self");
            let debug = compile_with_debug(side, &entry.source, &plain.ctor, entry.allow_return, true)
                .unwrap_or_else(|err| panic!("{id} ({side:?}) compiles without debug recording but not with it: {err}"));
            compared += 1;
            if debug.bytecode() != plain.bytecode() {
                differ.push(format!("{id} ({side:?}): {} -> {} bytes", plain.bytecode().len(), debug.bytecode().len()));
            }
        }
    }
    assert!(compared > 1000, "only {compared} compiles compared");
    assert!(differ.is_empty(), "debug recording changes the script of {} contracts:\n{}", differ.len(), differ.join("\n"));
}
