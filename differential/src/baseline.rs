//! What the framing guard costs, as measured on the branch that added it to 1.0.2.
//!
//! A contract that reads foreign input state may cost more than under 1.0.2 by exactly the guard,
//! so its sizes and seed costs are held to this baseline instead of to the old compiler.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::corpus::fixtures_dir;
use crate::harness::{ContractReport, SeedMetric};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SeedCost {
    pub units: u64,
    pub peak_stack: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GuardCost {
    pub bytes: usize,
    pub seeds: BTreeMap<String, SeedCost>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub contracts: BTreeMap<String, GuardCost>,
    #[serde(skip)]
    pub blessing: bool,
}

pub fn path() -> PathBuf {
    fixtures_dir().join("guard_baseline.json")
}

impl Baseline {
    pub fn load() -> Self {
        match fs::read_to_string(path()) {
            Ok(text) => serde_json::from_str(&text).expect("parse guard_baseline.json"),
            Err(_) => Baseline::default(),
        }
    }

    pub fn from_reports(reports: &[ContractReport]) -> Self {
        let contracts = reports
            .iter()
            .filter(|r| r.reads_foreign_state && r.compile == "ok")
            .map(|r| {
                let seeds = r
                    .entries
                    .values()
                    .flat_map(|e| &e.seeds)
                    .map(|s| (s.scenario.clone(), SeedCost { units: s.new_units, peak_stack: s.new_peak_stack }))
                    .collect();
                (r.id.clone(), GuardCost { bytes: r.new_bytes, seeds })
            })
            .collect();
        Baseline { contracts, blessing: false }
    }

    pub fn save(&self) {
        let text = serde_json::to_string_pretty(self).expect("serialise baseline");
        fs::write(path(), text + "\n").expect("write guard_baseline.json");
    }

    pub fn check_bytes(&self, id: &str, exempt: bool, old: usize, new: usize) -> Option<String> {
        if !exempt {
            return (new > old).then(|| format!("new script is larger: {old} -> {new} bytes"));
        }
        if self.blessing {
            return None;
        }
        match self.contracts.get(id) {
            Some(cost) => (new > cost.bytes).then(|| format!("larger than the guard baseline: {} -> {new} bytes", cost.bytes)),
            None => Some("reads foreign state but has no guard baseline".into()),
        }
    }

    pub fn check_seed(&self, id: &str, exempt: bool, metric: &SeedMetric) -> Option<String> {
        if !exempt || self.blessing {
            return None;
        }
        let Some(cost) = self.contracts.get(id).and_then(|c| c.seeds.get(&metric.scenario)) else {
            return Some(format!("seed `{}` has no guard baseline", metric.scenario));
        };
        (metric.new_units > cost.units || metric.new_peak_stack > cost.peak_stack).then(|| {
            format!(
                "costs more than the guard baseline: units {} -> {}, peak stack {} -> {}",
                cost.units, metric.new_units, cost.peak_stack, metric.new_peak_stack
            )
        })
    }
}
