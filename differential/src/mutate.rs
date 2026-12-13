use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

use crate::arg::Arg;
use crate::values;
use crate::scenario::{COV_A, COV_B, Lock, OutputSpec, PushKind, PushMutation, Scenario, Tamper, Unlock, World};

pub const RESIZE_LENGTHS: &[usize] = &[0, 1, 32, 75, 76, 255, 256, 520, 521, 4_096, 65_535, 65_536, 200_000];

fn interesting_value(rng: &mut StdRng, value: u64) -> u64 {
    match rng.gen_range(0..7) {
        0 => value.saturating_add(1),
        1 => value.saturating_sub(1),
        2 => 0,
        3 => value.saturating_mul(2),
        4 => value / 2,
        5 => i64::MAX as u64,
        _ => rng.gen_range(0..100_000),
    }
}

fn random_push(rng: &mut StdRng) -> PushKind {
    match rng.gen_range(0..10) {
        0 => PushKind::FlipBit(rng.r#gen()),
        1 => PushKind::Truncate(rng.gen_range(1..4)),
        2 => PushKind::Extend(rng.gen_range(1..4)),
        3 => PushKind::Resize(*RESIZE_LENGTHS.choose(rng).expect("non-empty")),
        4 => PushKind::WidenNumber,
        5 => PushKind::WideHeader,
        6 => PushKind::ReplaceNumber(values::INT_BOUNDARIES[rng.gen_range(0..values::INT_BOUNDARIES.len())]),
        7 => PushKind::ReplaceData(vec![]),
        8 => PushKind::Drop,
        _ => PushKind::Duplicate,
    }
}

fn mutate_state_field(world: &World, lock: &mut Lock, rng: &mut StdRng) -> Option<String> {
    let Lock::Instance { contract, state } = lock else {
        return None;
    };
    let compiled = world.contract(contract).ok()?;
    let fields = &compiled.contract().runtime_state.fields;
    let field = fields.choose(rng)?;
    state.insert(field.name.clone(), values::random(&field.ty, &compiled.abi, rng));
    Some(field.name.clone())
}

/// Applies one random mutation and describes it, or returns `None` if the chosen kind does not apply.
pub fn mutate(scn: &mut Scenario, world: &World, rng: &mut StdRng) -> Option<String> {
    let n_in = scn.inputs.len();
    let n_out = scn.outputs.len();
    match rng.gen_range(0..16) {
        0 | 1 => {
            let (contract, entry) = scn.subject_call().map(|(c, e)| (c.to_string(), e.to_string()))?;
            let compiled = world.contract(&contract).ok()?;
            let params = compiled.entry_params(&entry)?;
            let k = rng.gen_range(0..params.len().max(1));
            let ty = params.get(k)?.clone();
            let value = values::random(&ty, &compiled.abi, rng);
            scn.subject_args_mut()?[k] = value;
            Some(format!("arg {k} random"))
        }
        2 | 3 => {
            let kind = random_push(rng);
            let index = rng.gen_range(0..16);
            let label = format!("push {index} {kind:?}");
            scn.push_mutations.push(PushMutation { index, kind });
            Some(label)
        }
        4 => {
            let k = rng.gen_range(0..n_out.max(1));
            let out = scn.outputs.get_mut(k)?;
            out.value = interesting_value(rng, out.value);
            Some(format!("output {k} value {}", out.value))
        }
        5 => {
            let k = rng.gen_range(0..n_in);
            let input = &mut scn.inputs[k];
            input.value = interesting_value(rng, input.value);
            Some(format!("input {k} value {}", input.value))
        }
        6 => {
            let k = rng.gen_range(0..n_out.max(1));
            let out = scn.outputs.get_mut(k)?;
            out.covenant = match rng.gen_range(0..3) {
                0 => None,
                1 => Some((rng.gen_range(0..n_in as u16 + 1), out.covenant.map_or(COV_A, |c| c.1))),
                _ => Some((out.covenant.map_or(0, |c| c.0), COV_B)),
            };
            Some(format!("output {k} covenant {:?}", out.covenant))
        }
        7 => {
            let k = rng.gen_range(0..n_in);
            let input = &mut scn.inputs[k];
            input.covenant = match input.covenant {
                Some(_) if rng.gen_bool(0.5) => None,
                _ => Some(if rng.gen_bool(0.5) { COV_A } else { COV_B }),
            };
            Some(format!("input {k} covenant {:?}", input.covenant))
        }
        8 if n_in >= 2 => {
            let (i, j) = (rng.gen_range(0..n_in), rng.gen_range(0..n_in));
            if i == j {
                return None;
            }
            scn.inputs.swap(i, j);
            if scn.subject == i {
                scn.subject = j;
            } else if scn.subject == j {
                scn.subject = i;
            }
            Some(format!("swap inputs {i} {j}"))
        }
        9 if n_out >= 1 => {
            match rng.gen_range(0..4) {
                0 if n_out >= 2 => {
                    let (i, j) = (rng.gen_range(0..n_out), rng.gen_range(0..n_out));
                    scn.outputs.swap(i, j);
                    Some(format!("swap outputs {i} {j}"))
                }
                1 => {
                    let k = rng.gen_range(0..n_out);
                    scn.outputs.remove(k);
                    Some(format!("drop output {k}"))
                }
                2 => {
                    let k = rng.gen_range(0..n_out);
                    let copy = scn.outputs[k].clone();
                    scn.outputs.insert(k, copy);
                    Some(format!("duplicate output {k}"))
                }
                _ => {
                    scn.outputs.push(OutputSpec::new(Lock::OpTrue, 1_000));
                    Some("append output".to_string())
                }
            }
        }
        10 => {
            let k = rng.gen_range(0..n_in);
            scn.inputs[k].sequence = *[0u64, 1, 10, 1 << 22, u64::MAX, rng.r#gen()].choose(rng).expect("non-empty");
            scn.lock_time = *[0u64, 1, 1_000, 499_999_999_999, 500_000_000_000, rng.r#gen()].choose(rng).expect("non-empty");
            Some(format!("input {k} sequence {}, lock time {}", scn.inputs[k].sequence, scn.lock_time))
        }
        11 | 12 => {
            let foreign: Vec<usize> = (0..n_in)
                .filter(|&k| k != scn.subject && matches!(scn.inputs[k].lock, Lock::Instance { .. }))
                .filter(|&k| !matches!(scn.inputs[k].unlock, Unlock::Empty))
                .collect();
            let k = *foreign.choose(rng)?;
            let tamper = match rng.gen_range(0..4) {
                0 | 1 => Tamper::Reframe { widen: rng.gen_range(0..8), narrow: rng.gen_range(0..8) },
                2 => Tamper::Prepend(rng.r#gen()),
                _ => Tamper::SpkMismatch,
            };
            let label = format!("input {k} {tamper:?}");
            scn.inputs[k].tamper = Some(tamper);
            Some(label)
        }
        13 => {
            let k = rng.gen_range(0..n_out.max(1));
            let field = mutate_state_field(world, &mut scn.outputs.get_mut(k)?.lock, rng)?;
            Some(format!("output {k} state {field}"))
        }
        14 => {
            let k = rng.gen_range(0..n_in);
            if k == scn.subject {
                return None;
            }
            let field = mutate_state_field(world, &mut scn.inputs[k].lock, rng)?;
            Some(format!("input {k} state {field}"))
        }
        15 => {
            let args = scn.subject_args_mut()?;
            let k = rng.gen_range(0..args.len().max(1));
            match args.get_mut(k)? {
                Arg::Sig(n) => *n = (*n + 1) % 3,
                Arg::Pubkey(n) => *n = (*n + 1) % 3,
                Arg::Int(v) => *v = v.wrapping_add(if rng.gen_bool(0.5) { 1 } else { -1 }),
                Arg::Bytes(bytes) if !bytes.is_empty() => {
                    let i = rng.gen_range(0..bytes.len());
                    bytes[i] ^= 1;
                }
                _ => return None,
            }
            Some(format!("arg {k} nudged"))
        }
        _ => None,
    }
}
