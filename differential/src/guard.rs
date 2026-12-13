//! Decides whether a case the new script rejects and the old one accepts is the framing guard's.
//!
//! The guard requires a foreign input's state window to be canonically framed and its UTXO to
//! commit to that window. A rejection is sanctioned only when some foreign input violates that
//! under the layout of a contract in the scenario, and rewriting exactly those inputs into honest
//! form, keeping every payload byte the old script read, makes both sides accept.

use kaspa_consensus_core::tx::TransactionInput;

use crate::compilers::Compiled;
use crate::exec::execute;
use crate::scenario::{Concrete, Scenario, World};
use crate::script;

const MAX_REPAIRS: usize = 64;

/// The last `bytecode.len()` bytes of the input's signature script, where a reader expecting
/// `compiled` looks for it.
fn window<'a>(input: &'a TransactionInput, compiled: &Compiled) -> Option<&'a [u8]> {
    let sig = &input.signature_script;
    let n = compiled.bytecode().len();
    (sig.len() >= n).then(|| &sig[sig.len() - n..])
}

fn canonical_headers(window: &[u8], compiled: &Compiled) -> Vec<u8> {
    let mut out = window.to_vec();
    let mut pos = compiled.state_span().0;
    for (header, payload) in compiled.state_pushes() {
        let expected = script::data_header(payload);
        if expected.len() == header && pos + header <= out.len() {
            out[pos..pos + header].copy_from_slice(&expected);
        }
        pos += header + payload;
    }
    out
}

fn dishonest(case: &Concrete, j: usize, compiled: &Compiled) -> bool {
    let Some(window) = window(&case.tx.inputs[j], compiled) else {
        return false;
    };
    let bound = case.utxos[j].script_public_key == script::p2sh(window);
    !bound || canonical_headers(window, compiled) != window
}

fn repair(case: &Concrete, plan: &[(usize, &Compiled)]) -> Option<Concrete> {
    let mut repaired = case.clone();
    for &(j, compiled) in plan {
        let input = &mut repaired.tx.inputs[j];
        let fixed = canonical_headers(window(input, compiled)?, compiled);
        let chunks = script::pushes(&input.signature_script)?;
        let (_, args) = chunks.split_last()?;
        let mut sigscript: Vec<u8> = args.iter().flat_map(|c| c.raw.clone()).collect();
        sigscript.extend(script::push_with_header(&fixed));
        input.signature_script = sigscript;
        repaired.utxos[j].script_public_key = script::p2sh(&fixed);
    }
    Some(repaired)
}

pub fn classify(scn: &Scenario, worlds: [&World; 2], cases: [&Concrete; 2]) -> Result<(), String> {
    let aliases: Vec<String> = worlds[0].contracts().map(|(alias, _)| alias.clone()).collect();
    let mut choices: Vec<(usize, Vec<&str>)> = Vec::new();
    for j in 0..cases[0].tx.inputs.len() {
        if j == scn.subject {
            continue;
        }
        let hypotheses: Vec<&str> = aliases
            .iter()
            .filter(|alias| {
                (0..2).any(|s| worlds[s].contract(alias).is_ok_and(|compiled| dishonest(cases[s], j, compiled)))
            })
            .map(String::as_str)
            .collect();
        if !hypotheses.is_empty() {
            choices.push((j, hypotheses));
        }
    }
    if choices.is_empty() {
        return Err("every foreign input is canonically framed and bound to its script".into());
    }

    // Every combination of "leave as is" or "repair under one hypothesis" per input, smallest first.
    let mut plans: Vec<Vec<(usize, &str)>> = vec![Vec::new()];
    for (j, hypotheses) in &choices {
        let mut next = Vec::new();
        for plan in &plans {
            next.push(plan.clone());
            for alias in hypotheses {
                let mut extended = plan.clone();
                extended.push((*j, *alias));
                next.push(extended);
            }
        }
        plans = next;
        if plans.len() > MAX_REPAIRS * 4 {
            break;
        }
    }
    plans.retain(|plan| !plan.is_empty());
    plans.sort_by_key(Vec::len);
    plans.truncate(MAX_REPAIRS);

    for plan in plans {
        let mut runs = Vec::new();
        for s in 0..2 {
            let resolved: Option<Vec<(usize, &Compiled)>> =
                plan.iter().map(|(j, alias)| worlds[s].contract(alias).ok().map(|c| (*j, c))).collect();
            let Some(repaired) = resolved.and_then(|resolved| repair(cases[s], &resolved)) else {
                break;
            };
            runs.push(execute(&repaired, false));
        }
        if runs.len() == 2 && runs.iter().all(|run| run.verdict.is_accept()) {
            return Ok(());
        }
    }
    Err(format!("no honest rewrite of the foreign inputs {:?} makes both sides accept", choices.iter().map(|c| c.0).collect::<Vec<_>>()))
}
