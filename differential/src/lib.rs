//! Differential tests of this workspace's SilverScript compiler against the published
//! silverscript-lang 1.0.2.
//!
//! Every corpus contract is compiled by both compilers, and every case is a transaction built for
//! each side by that side's own compiler and ABI, then executed on the kaspa script engine.

pub mod arg;
pub mod baseline;
pub mod compilers;
pub mod corpus;
pub mod exec;
pub mod guard;
pub mod harness;
pub mod keys;
pub mod manifest;
pub mod mutate;
pub mod oracle;
pub mod report;
pub mod scenario;
pub mod script;
pub mod seeds;
pub mod values;

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use baseline::Baseline;
use corpus::Corpus;
use harness::{Config, ContractReport, Harness};

/// Runs every corpus contract whose id contains `filter`, in parallel, in corpus order.
pub fn run_all(corpus: &Corpus, config: &Config, baseline: &Baseline, filter: Option<&str>) -> Vec<ContractReport> {
    let ids: Vec<&String> = corpus.entries.keys().filter(|id| filter.is_none_or(|f| id.contains(f))).collect();
    let threads = std::env::var("DIFF_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut harness = Harness::new(corpus, config.clone(), baseline);
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(id) = ids.get(i) else { break };
                    let report = harness.run_contract(id);
                    results.lock().expect("results lock").push(report);
                }
            });
        }
    });
    let mut reports = results.into_inner().expect("results lock");
    reports.sort_by(|a, b| a.id.cmp(&b.id));
    reports
}
