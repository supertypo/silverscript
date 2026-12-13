//! Completes a scenario from the old script's own expectations, to find valid seeds.
//!
//! When the old script fails a check, the trace often names the value it wanted: an equality
//! between something the scenario chose and something the script computed, or a lock time. The
//! scenario is then changed to supply that value. A covenant output becomes the contract instance
//! whose P2SH the script computed, so each side rebuilds it with its own compiler.

use std::collections::BTreeMap;

use silverscript_abi::TypeArtifact;

use crate::arg::Arg;
use crate::exec::{Run, Verdict};
use crate::scenario::{Concrete, Lock, Scenario, World};
use crate::script;

fn parse_stack(line: &str) -> Vec<Vec<u8>> {
    let Some(pos) = line.rfind("dstack: [") else {
        return Vec::new();
    };
    let body = line[pos + 9..].trim_end_matches(']');
    body.split(", ")
        .filter_map(|item| {
            let hex = item.trim().trim_matches('"').strip_prefix("0x")?;
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()).collect()
        })
        .collect()
}

fn opcode_name(line: &str) -> &str {
    let rest = line.strip_prefix("Executing opcode: ").unwrap_or("");
    let end = rest.find([',', '(', ' ']).unwrap_or(rest.len());
    &rest[..end]
}

const EQUALITIES: &[&str] = &["OpEqual", "OpEqualVerify", "OpNumEqual", "OpNumEqualVerify"];

/// The two operands of the equality whose failure ended the trace.
fn failed_equality(trace: &[String]) -> Option<(Vec<u8>, Vec<u8>)> {
    let last = trace.len().checked_sub(1)?;
    let line = match opcode_name(&trace[last]) {
        "OpVerify" => &trace[last.checked_sub(1)?],
        _ => &trace[last],
    };
    if !EQUALITIES.contains(&opcode_name(line)) {
        return None;
    }
    let stack = parse_stack(line);
    let [.., a, b] = stack.as_slice() else {
        return None;
    };
    (a != b).then(|| (a.clone(), b.clone()))
}

fn decode_number(data: &[u8]) -> Option<i64> {
    if data.len() > 8 {
        return None;
    }
    let Some((last, _)) = data.split_last() else {
        return Some(0);
    };
    let mut magnitude: u64 = 0;
    for (i, byte) in data.iter().enumerate() {
        let byte = if i == data.len() - 1 { byte & 0x7f } else { *byte };
        magnitude |= (byte as u64) << (8 * i);
    }
    let magnitude = i64::try_from(magnitude).ok()?;
    Some(if last & 0x80 != 0 { -magnitude } else { magnitude })
}

fn typed(ty: &TypeArtifact, data: &[u8]) -> Option<Arg> {
    match ty {
        TypeArtifact::Int | TypeArtifact::Temporal => decode_number(data).map(Arg::Int),
        TypeArtifact::Bool => Some(Arg::Bool(data.iter().any(|b| *b != 0))),
        TypeArtifact::Byte => (data.len() == 1).then(|| Arg::Byte(data[0])),
        TypeArtifact::Bytes | TypeArtifact::Pubkey => Some(Arg::Bytes(data.to_vec())),
        TypeArtifact::Text => String::from_utf8(data.to_vec()).ok().map(Arg::Text),
        TypeArtifact::FixedBytes { len } => (data.len() == *len).then(|| Arg::Bytes(data.to_vec())),
        _ => None,
    }
}

fn complete_output_spk(scn: &Scenario, world: &World, concrete: &Concrete, run: &Run, a: &[u8], b: &[u8]) -> Option<Scenario> {
    let spks: Vec<Vec<u8>> = concrete.tx.outputs.iter().map(|o| script::versioned(&o.script_public_key)).collect();
    let (index, expected) = spks.iter().enumerate().find_map(|(k, spk)| {
        if spk == a {
            Some((k, b.to_vec()))
        } else if spk == b {
            Some((k, a.to_vec()))
        } else {
            None
        }
    })?;
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for line in &run.trace {
        for element in parse_stack(line) {
            if element.len() > 8 && !candidates.contains(&element) {
                candidates.push(element);
            }
        }
    }
    for candidate in candidates {
        if script::versioned(&script::p2sh(&candidate)) != expected {
            continue;
        }
        for (alias, compiled) in world.contracts() {
            let (prefix, suffix) = (compiled.prefix(), compiled.suffix());
            if candidate.len() < prefix.len() + suffix.len() || !candidate.starts_with(prefix) || !candidate.ends_with(suffix) {
                continue;
            }
            let Ok(state) = compiled.decode_state(&candidate[prefix.len()..candidate.len() - suffix.len()]) else {
                continue;
            };
            let state: BTreeMap<String, Arg> = state.iter().map(|(k, v)| (k.clone(), Arg::from_value(v))).collect();
            let mut next = scn.clone();
            next.outputs[index].lock = Lock::Instance { contract: alias.clone(), state };
            return Some(next);
        }
        return None;
    }
    // A plain script public key the script expects verbatim, such as a payout address. A P2SH the
    // old compiler derived from its own scripts would not carry over to the new side.
    let is_p2sh = expected.len() == 37 && expected[2] == 0xaa && expected[3] == 0x20 && expected[36] == 0x87;
    (!is_p2sh && expected.len() >= 2 && expected.len() < 200).then(|| {
        let mut next = scn.clone();
        next.outputs[index].lock = Lock::Spk(expected);
        next
    })
}

fn complete_arg(scn: &Scenario, world: &World, concrete: &Concrete, a: &[u8], b: &[u8]) -> Option<Scenario> {
    let (contract, entry) = scn.subject_call()?;
    let params = world.contract(contract).ok()?.entry_params(entry)?;
    let chunks = script::pushes(&concrete.tx.inputs[concrete.subject].signature_script)?;
    if chunks.len() != params.len() + 2 {
        return None;
    }
    for (k, ty) in params.iter().enumerate() {
        let data = &chunks[k].data;
        let wanted = if data == a {
            b
        } else if data == b {
            a
        } else {
            continue;
        };
        let value = typed(ty, wanted)?;
        let mut next = scn.clone();
        let args = next.subject_args_mut()?;
        if args[k] == value {
            return None;
        }
        args[k] = value;
        return Some(next);
    }
    None
}

/// A state field of a contract input whose payload is one operand becomes the other operand.
fn complete_state(scn: &Scenario, world: &World, a: &[u8], b: &[u8]) -> Option<Scenario> {
    for (k, input) in scn.inputs.iter().enumerate() {
        let Lock::Instance { contract, state } = &input.lock else { continue };
        let compiled = world.contract(contract).ok()?;
        let values = world.state(contract, state).ok()?;
        let encoded = compiled.encode_state(&values).ok()?;
        let chunks = script::pushes(&encoded)?;
        let fields = &compiled.contract().runtime_state.fields;
        if chunks.len() != fields.len() {
            continue;
        }
        for (field, chunk) in fields.iter().zip(&chunks) {
            let wanted = if chunk.data == a {
                b
            } else if chunk.data == b {
                a
            } else {
                continue;
            };
            let Some(value) = typed(&field.ty, wanted) else { continue };
            let mut next = scn.clone();
            if let Lock::Instance { state, .. } = &mut next.inputs[k].lock {
                state.insert(field.name.clone(), value);
            }
            return Some(next);
        }
    }
    None
}

fn complete_value(scn: &Scenario, concrete: &Concrete, a: &[u8], b: &[u8]) -> Option<Scenario> {
    let (x, y) = (decode_number(a)?, decode_number(b)?);
    let pick = |value: u64| {
        if script::encode_number(value as i64) == a {
            Some(y)
        } else if script::encode_number(value as i64) == b {
            Some(x)
        } else {
            None
        }
    };
    for (k, output) in concrete.tx.outputs.iter().enumerate() {
        if let Some(wanted) = pick(output.value).filter(|w| *w >= 0) {
            let mut next = scn.clone();
            next.outputs[k].value = wanted as u64;
            return Some(next);
        }
    }
    for (k, utxo) in concrete.utxos.iter().enumerate() {
        if let Some(wanted) = pick(utxo.amount).filter(|w| *w > 0) {
            let mut next = scn.clone();
            next.inputs[k].value = wanted as u64;
            return Some(next);
        }
    }
    None
}

fn complete_lock_time(scn: &Scenario, run: &Run) -> Option<Scenario> {
    let Verdict::Reject(message) = &run.verdict else {
        return None;
    };
    if !message.starts_with("UnsatisfiedLockTime") {
        return None;
    }
    let numbers: Vec<u64> =
        message.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    let mut next = scn.clone();
    if message.contains("mismatched locktime types") {
        next.lock_time = *numbers.get(1)?;
    } else if message.contains("greater than the transaction locktime") {
        let (wanted, have) = (*numbers.first()?, *numbers.get(1)?);
        if have == scn.lock_time {
            next.lock_time = wanted;
        } else {
            next.inputs[scn.subject].sequence = wanted;
        }
    } else if message.contains("finalized") {
        next.inputs[scn.subject].sequence = 0;
    } else {
        return None;
    }
    Some(next)
}

/// Returns a scenario changed toward what the old script expected, or `None` if the trace names nothing.
pub fn complete(scn: &Scenario, world: &World, concrete: &Concrete, run: &Run) -> Option<Scenario> {
    if let Some(next) = complete_lock_time(scn, run) {
        return Some(next);
    }
    let (a, b) = failed_equality(&run.trace)?;
    complete_output_spk(scn, world, concrete, run, &a, &b)
        .or_else(|| complete_arg(scn, world, concrete, &a, &b))
        .or_else(|| complete_state(scn, world, &a, &b))
        .or_else(|| complete_value(scn, concrete, &a, &b))
}
