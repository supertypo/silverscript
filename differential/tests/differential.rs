use std::path::PathBuf;

use silverscript_differential::baseline::Baseline;
use silverscript_differential::corpus::{self, Corpus};
use silverscript_differential::harness::Config;
use silverscript_differential::{manifest, report, run_all};

fn report_dir() -> PathBuf {
    std::env::var_os("DIFF_REPORT_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("differential"))
}

#[test]
fn lockfile_resolves_the_base_compiler_from_crates_io() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).expect("read Cargo.lock");
    let packages: Vec<&str> = lock.split("[[package]]").filter(|p| p.contains("name = \"silverscript-lang\"\n")).collect();
    assert_eq!(packages.len(), 2, "expected the workspace and the crates.io silverscript-lang");
    let registry: Vec<&&str> = packages.iter().filter(|p| p.contains("source = \"registry+https://github.com/rust-lang/crates.io-index\"")).collect();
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
