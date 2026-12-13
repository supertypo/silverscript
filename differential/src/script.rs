use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::{OpCheckSig, OpTrue};
use kaspa_txscript::pay_to_script_hash_script;

/// One push of a push-only script: its raw bytes and the data it pushes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub raw: Vec<u8>,
    pub data: Vec<u8>,
}

/// Splits a push-only script into its pushes, or `None` if it holds anything else.
pub fn pushes(script: &[u8]) -> Option<Vec<Chunk>> {
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < script.len() {
        let op = script[i];
        let (header, len) = match op {
            0x00 => (1, 0),
            0x01..=0x4b => (1, op as usize),
            0x4c => (2, *script.get(i + 1)? as usize),
            0x4d => (3, u16::from_le_bytes([*script.get(i + 1)?, *script.get(i + 2)?]) as usize),
            0x4e => (5, u32::from_le_bytes(script.get(i + 1..i + 5)?.try_into().ok()?) as usize),
            0x4f => {
                chunks.push(Chunk { raw: vec![op], data: vec![0x81] });
                i += 1;
                continue;
            }
            0x51..=0x60 => {
                chunks.push(Chunk { raw: vec![op], data: vec![op - 0x50] });
                i += 1;
                continue;
            }
            _ => return None,
        };
        let end = i.checked_add(header)?.checked_add(len)?;
        let data = script.get(i + header..end)?.to_vec();
        chunks.push(Chunk { raw: script[i..end].to_vec(), data });
        i = end;
    }
    Some(chunks)
}

/// The opcodes of a script, without push payloads.
pub fn opcodes(script: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < script.len() {
        let op = script[i];
        out.push(op);
        let skip = match op {
            0x01..=0x4b => 1 + op as usize,
            0x4c => 2 + script.get(i + 1).copied().unwrap_or(0) as usize,
            0x4d => 3 + script.get(i + 1..i + 3).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize),
            0x4e => 5 + script.get(i + 1..i + 5).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize),
            _ => 1,
        };
        i += skip;
    }
    out
}

/// The header the state encoder uses for a payload of `len` bytes.
pub fn data_header(len: usize) -> Vec<u8> {
    match len {
        0..=0x4b => vec![len as u8],
        0x4c..=0xff => vec![0x4c, len as u8],
        0x100..=0xffff => {
            let mut out = vec![0x4d];
            out.extend((len as u16).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0x4e];
            out.extend((len as u32).to_le_bytes());
            out
        }
    }
}

/// Pushes `data` with an explicit length header, never a small-integer opcode.
pub fn push_with_header(data: &[u8]) -> Vec<u8> {
    let mut out = data_header(data.len());
    out.extend_from_slice(data);
    out
}

/// The minimal push for `data`.
pub fn push_minimal(data: &[u8]) -> Vec<u8> {
    match data {
        [] => vec![0x00],
        [n @ 1..=16] => vec![0x50 + n],
        [0x81] => vec![0x4f],
        _ => push_with_header(data),
    }
}

/// A non-minimal header for the same data: one size class wider than needed.
pub fn push_wide_header(data: &[u8]) -> Vec<u8> {
    let mut out = if data.len() <= 0xff {
        vec![0x4c, data.len() as u8]
    } else if data.len() <= 0xffff {
        let mut out = vec![0x4e];
        out.extend((data.len() as u32).to_le_bytes());
        out
    } else {
        data_header(data.len())
    };
    out.extend_from_slice(data);
    out
}

/// Script number encoding, minimal.
pub fn encode_number(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    let mut out = Vec::new();
    while magnitude > 0 {
        out.push((magnitude & 0xff) as u8);
        magnitude >>= 8;
    }
    if out.last().is_some_and(|byte| byte & 0x80 != 0) {
        out.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        *out.last_mut().expect("non-empty") |= 0x80;
    }
    out
}

/// The same number with one redundant byte: the sign moves into an extra top byte.
pub fn widen_number(data: &[u8]) -> Vec<u8> {
    match data.split_last() {
        None => vec![0x00],
        Some((last, rest)) => {
            let mut out = rest.to_vec();
            out.push(last & 0x7f);
            out.push(last & 0x80);
            out
        }
    }
}

pub fn p2sh(redeem: &[u8]) -> ScriptPublicKey {
    pay_to_script_hash_script(redeem)
}

pub fn op_true() -> ScriptPublicKey {
    ScriptPublicKey::new(0, vec![OpTrue].into())
}

pub fn p2pk(xonly: &[u8; 32]) -> ScriptPublicKey {
    let mut script = vec![0x20];
    script.extend_from_slice(xonly);
    script.push(OpCheckSig);
    ScriptPublicKey::new(0, script.into())
}

/// The `version ‖ script` form that script public key introspection returns.
pub fn versioned(spk: &ScriptPublicKey) -> Vec<u8> {
    let mut out = spk.version().to_be_bytes().to_vec();
    out.extend_from_slice(spk.script());
    out
}

pub fn blake2b(data: &[u8]) -> Vec<u8> {
    blake2b_simd::Params::new().hash_length(32).hash(data).as_bytes().to_vec()
}
