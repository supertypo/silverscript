use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::harness::{ContractReport, Counts};

#[derive(Debug, Default, Serialize)]
pub struct Totals {
    pub contracts: usize,
    pub compiled: usize,
    pub rejected_by_both: usize,
    pub refused_by_guard: usize,
    pub entries: usize,
    pub entries_with_accepts: usize,
    pub cases: Counts,
    pub seed_failures: usize,
}

pub fn totals(reports: &[ContractReport]) -> Totals {
    let mut t = Totals { contracts: reports.len(), ..Default::default() };
    for r in reports {
        match r.compile.as_str() {
            "ok" => t.compiled += 1,
            "rejected by both" => t.rejected_by_both += 1,
            "refused by the guard" => t.refused_by_guard += 1,
            _ => {}
        }
        t.seed_failures += r.seed_failures.len();
        t.cases.mismatch += r.mismatches.iter().filter(|m| m.entry.is_empty()).count();
        for e in r.entries.values() {
            t.entries += 1;
            t.entries_with_accepts += usize::from(e.counts.accept > 0);
            let c = &e.counts;
            t.cases.accept += c.accept;
            t.cases.reject += c.reject;
            t.cases.resource += c.resource;
            t.cases.sanctioned += c.sanctioned;
            t.cases.mismatch += c.mismatch;
            t.cases.unbuildable += c.unbuildable;
        }
    }
    t
}

fn delta(old: u64, new: u64) -> String {
    let d = new as i64 - old as i64;
    if d == 0 { "0".into() } else { format!("{d:+}") }
}

pub fn markdown(reports: &[ContractReport]) -> String {
    let t = totals(reports);
    let mut out = String::new();
    let _ = writeln!(out, "# Differential report: workspace compiler against silverscript-lang 1.0.2\n");
    let _ = writeln!(
        out,
        "{} contracts, {} compile on both, {} rejected by both, {} refused only by the new compiler's guard. {} entries, {} with an accepted case.\n",
        t.contracts, t.compiled, t.rejected_by_both, t.refused_by_guard, t.entries, t.entries_with_accepts
    );
    let c = &t.cases;
    let _ = writeln!(
        out,
        "Cases: {} accept, {} reject, {} resource, {} sanctioned guard rejections, {} unbuildable, **{} mismatches**, {} seed failures.\n",
        c.accept, c.reject, c.resource, c.sanctioned, c.unbuildable, c.mismatch, t.seed_failures
    );

    let _ = writeln!(out, "## Static size, contracts without foreign state reads\n");
    let _ = writeln!(out, "| contract | old bytes | new bytes | delta |\n|---|---:|---:|---:|");
    for r in reports.iter().filter(|r| r.compile == "ok" && !r.reads_foreign_state) {
        let _ = writeln!(out, "| {} | {} | {} | {} |", r.id, r.old_bytes, r.new_bytes, delta(r.old_bytes as u64, r.new_bytes as u64));
    }

    let _ = writeln!(out, "\n## Contracts that read foreign input state (framing guard deltas)\n");
    let _ = writeln!(out, "| contract | old bytes | new bytes | delta |\n|---|---:|---:|---:|");
    for r in reports.iter().filter(|r| r.compile == "ok" && r.reads_foreign_state) {
        let _ = writeln!(out, "| {} | {} | {} | {} |", r.id, r.old_bytes, r.new_bytes, delta(r.old_bytes as u64, r.new_bytes as u64));
    }

    let refused: Vec<_> = reports.iter().filter(|r| r.compile == "refused by the guard").map(|r| r.id.as_str()).collect();
    if !refused.is_empty() {
        let _ = writeln!(out, "\nRefused by the new compiler as unguarded reads: {}\n", refused.join(", "));
    }

    let _ = writeln!(out, "\n## Seed costs per entry\n");
    let _ = writeln!(
        out,
        "| contract | entry | seed | old units | new units | delta | old peak stack | new peak stack | guard |\n|---|---|---|---:|---:|---:|---:|---:|---|"
    );
    for r in reports {
        for (entry, e) in &r.entries {
            for s in &e.seeds {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                    r.id,
                    entry,
                    s.scenario,
                    s.old_units,
                    s.new_units,
                    delta(s.old_units, s.new_units),
                    s.old_peak_stack,
                    s.new_peak_stack,
                    if r.reads_foreign_state { "yes" } else { "" }
                );
            }
        }
    }

    let _ = writeln!(out, "\n## Coverage per entry\n");
    let _ = writeln!(
        out,
        "| contract | entry | accept | reject | resource | sanctioned | mismatch | unbuildable |\n|---|---|---:|---:|---:|---:|---:|---:|"
    );
    for r in reports {
        for (entry, e) in &r.entries {
            let c = &e.counts;
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                r.id, entry, c.accept, c.reject, c.resource, c.sanctioned, c.mismatch, c.unbuildable
            );
        }
    }

    let failures: Vec<_> = reports.iter().flat_map(|r| r.seed_failures.iter().map(move |f| (r, f))).collect();
    if !failures.is_empty() {
        let _ = writeln!(out, "\n## Seed failures\n");
        for (r, f) in failures {
            let _ = writeln!(out, "- {}: {}", r.id, f);
        }
    }
    let mismatches: Vec<_> = reports.iter().flat_map(|r| &r.mismatches).collect();
    if !mismatches.is_empty() {
        let _ = writeln!(out, "\n## Mismatches\n");
        for m in mismatches {
            let _ = writeln!(
                out,
                "### {} {} {}\n\n{}\n\nold: {}\nnew: {}\n\n```\n{}\n```\n",
                m.contract, m.entry, m.scenario, m.detail, m.old, m.new, m.repro
            );
        }
    }
    out
}

pub fn write(dir: &Path, reports: &[ContractReport]) {
    fs::create_dir_all(dir).expect("create report dir");
    let json = serde_json::json!({ "totals": totals(reports), "contracts": reports });
    fs::write(dir.join("differential-report.json"), serde_json::to_string_pretty(&json).expect("serialise report"))
        .expect("write json report");
    fs::write(dir.join("differential-report.md"), markdown(reports)).expect("write markdown report");
}
