use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use kaspa_consensus_core::Hash;
use kaspa_consensus_core::hashing::sighash::{SigHashReusedValuesUnsync, calc_ecdsa_signature_hash, calc_schnorr_signature_hash};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
    TransactionOutput, UtxoEntry,
};
use secp256k1::{Message, SECP256K1};
use serde::{Deserialize, Serialize};
use silverscript_abi::ArtifactValue;

use crate::arg::{Arg, Signer};
use crate::compilers::{Compiled, Side, compile};
use crate::corpus::Corpus;
use crate::keys;
use crate::script::{self, Chunk};

pub const COV_A: Hash = Hash::from_bytes([0xa1; 32]);
pub const COV_B: Hash = Hash::from_bytes([0xb2; 32]);

/// A contract a scenario uses: a corpus source and, optionally, constructor arguments other than
/// the corpus defaults.
#[derive(Clone, Debug)]
pub struct ContractInst {
    pub source: String,
    pub ctor: Option<Vec<Arg>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Lock {
    /// P2SH of the contract's script with these state fields replaced.
    Instance {
        contract: String,
        state: BTreeMap<String, Arg>,
    },
    OpTrue,
    P2pk(u8),
    /// A raw `version ‖ script` script public key.
    Spk(Vec<u8>),
}

impl Lock {
    pub fn instance(contract: &str) -> Self {
        Lock::Instance { contract: contract.to_string(), state: BTreeMap::new() }
    }

    pub fn with_state(contract: &str, state: impl IntoIterator<Item = (&'static str, Arg)>) -> Self {
        Lock::Instance { contract: contract.to_string(), state: state.into_iter().map(|(k, v)| (k.to_string(), v)).collect() }
    }

    pub fn dependencies(&self, out: &mut Vec<String>) {
        if let Lock::Instance { contract, state } = self {
            out.push(contract.clone());
            state.values().for_each(|value| value.dependencies(out));
        }
    }
}

#[derive(Clone, Debug)]
pub enum Unlock {
    Empty,
    /// Only the push of the redeem script.
    Redeem,
    Call {
        entry: String,
        args: Vec<Arg>,
    },
}

/// Changes a foreign input's script after it is built, for the framing guard's sake.
#[derive(Clone, Debug, PartialEq)]
pub enum Tamper {
    /// Widens state push `widen`'s header by one byte and shortens push `narrow` by one byte, so the
    /// region keeps its length. The UTXO commits to the forged script.
    Reframe { widen: usize, narrow: usize },
    /// Prepends one byte to the redeem script; the UTXO commits to the longer script.
    Prepend(u8),
    /// The UTXO commits to a different script than the one pushed.
    SpkMismatch,
}

#[derive(Clone, Debug)]
pub struct InputSpec {
    pub lock: Lock,
    pub value: u64,
    pub covenant: Option<Hash>,
    pub sequence: u64,
    pub unlock: Unlock,
    pub tamper: Option<Tamper>,
}

impl InputSpec {
    pub fn unlock_args(&self) -> Option<&Vec<Arg>> {
        match &self.unlock {
            Unlock::Call { args, .. } => Some(args),
            _ => None,
        }
    }

    pub fn new(lock: Lock, unlock: Unlock) -> Self {
        Self { lock, value: 10_000, covenant: None, sequence: 0, unlock, tamper: None }
    }

    pub fn value(mut self, value: u64) -> Self {
        self.value = value;
        self
    }

    pub fn covenant(mut self, id: Hash) -> Self {
        self.covenant = Some(id);
        self
    }

    pub fn sequence(mut self, sequence: u64) -> Self {
        self.sequence = sequence;
        self
    }
}

#[derive(Clone, Debug)]
pub struct OutputSpec {
    pub lock: Lock,
    pub value: u64,
    pub covenant: Option<(u16, Hash)>,
}

impl OutputSpec {
    pub fn new(lock: Lock, value: u64) -> Self {
        Self { lock, value, covenant: None }
    }

    pub fn bound(mut self, authorizing_input: u16, id: Hash) -> Self {
        self.covenant = Some((authorizing_input, id));
        self
    }
}

/// Byte-level changes to one push of the executed input's arguments, applied identically on both sides.
#[derive(Clone, Debug, PartialEq)]
pub enum PushKind {
    FlipBit(usize),
    Truncate(usize),
    Extend(usize),
    Resize(usize),
    WidenNumber,
    WideHeader,
    ReplaceNumber(i64),
    ReplaceData(Vec<u8>),
    Drop,
    Duplicate,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PushMutation {
    pub index: usize,
    pub kind: PushKind,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub contracts: Vec<(String, ContractInst)>,
    pub inputs: Vec<InputSpec>,
    pub outputs: Vec<OutputSpec>,
    pub subject: usize,
    pub lock_time: u64,
    pub push_mutations: Vec<PushMutation>,
}

impl Scenario {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            contracts: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            subject: 0,
            lock_time: 0,
            push_mutations: Vec::new(),
        }
    }

    pub fn contract(mut self, alias: &str, source: &str, ctor: Option<Vec<Arg>>) -> Self {
        self.contracts.push((alias.to_string(), ContractInst { source: source.to_string(), ctor }));
        self
    }

    pub fn input(mut self, input: InputSpec) -> Self {
        self.inputs.push(input);
        self
    }

    pub fn output(mut self, output: OutputSpec) -> Self {
        self.outputs.push(output);
        self
    }

    pub fn subject(mut self, index: usize) -> Self {
        self.subject = index;
        self
    }

    pub fn lock_time(mut self, lock_time: u64) -> Self {
        self.lock_time = lock_time;
        self
    }

    /// The alias of the executed contract and the entry it calls.
    pub fn subject_call(&self) -> Option<(&str, &str)> {
        let input = self.inputs.get(self.subject)?;
        match (&input.lock, &input.unlock) {
            (Lock::Instance { contract, .. }, Unlock::Call { entry, .. }) => Some((contract, entry)),
            _ => None,
        }
    }

    pub fn subject_args_mut(&mut self) -> Option<&mut Vec<Arg>> {
        match &mut self.inputs.get_mut(self.subject)?.unlock {
            Unlock::Call { args, .. } => Some(args),
            _ => None,
        }
    }
}

type CacheKey = (Side, String, String, bool);

/// Compiled contracts by source, constructor arguments and side.
#[derive(Default)]
pub struct CompileCache {
    entries: HashMap<CacheKey, Result<Arc<Compiled>, String>>,
}

impl CompileCache {
    pub fn get(
        &mut self,
        side: Side,
        id: &str,
        source: &str,
        ctor: &[ArtifactValue],
        allow_return: bool,
    ) -> Result<Arc<Compiled>, String> {
        let key = (side, id.to_string(), serde_json::to_string(ctor).expect("serialisable"), allow_return);
        self.entries.entry(key).or_insert_with(|| compile(side, source, ctor, allow_return).map(Arc::new)).clone()
    }
}

/// One side's compiled contracts for a scenario.
pub struct World {
    pub side: Side,
    contracts: BTreeMap<String, Arc<Compiled>>,
}

impl World {
    pub fn build(side: Side, corpus: &Corpus, insts: &[(String, ContractInst)], cache: &mut CompileCache) -> Result<World, String> {
        let mut world = World { side, contracts: BTreeMap::new() };
        // A constructor may name a corpus source directly; it is compiled with its defaults.
        let mut all: Vec<(String, ContractInst)> = insts.to_vec();
        let mut i = 0;
        while i < all.len() {
            let entry = corpus.get(&all[i].1.source)?;
            let mut deps = Vec::new();
            all[i].1.ctor.as_ref().unwrap_or(&entry.ctor).iter().for_each(|arg| arg.dependencies(&mut deps));
            for dep in deps {
                if !all.iter().any(|(alias, _)| alias == &dep) && corpus.get(&dep).is_ok() {
                    all.push((dep.clone(), ContractInst { source: dep, ctor: None }));
                }
            }
            i += 1;
        }
        let mut pending: Vec<&(String, ContractInst)> = all.iter().collect();
        while !pending.is_empty() {
            let before = pending.len();
            let mut rest = Vec::new();
            for item in pending {
                let (alias, inst) = item;
                let entry = corpus.get(&inst.source)?;
                let ctor = inst.ctor.as_ref().unwrap_or(&entry.ctor);
                let mut deps = Vec::new();
                ctor.iter().for_each(|arg| arg.dependencies(&mut deps));
                if deps.iter().any(|dep| !world.contracts.contains_key(dep)) {
                    rest.push(item);
                    continue;
                }
                let args = ctor.iter().map(|arg| arg.resolve(&world, None)).collect::<Result<Vec<_>, _>>()?;
                let compiled = cache.get(side, &inst.source, &entry.source, &args, entry.allow_return)?;
                world.contracts.insert(alias.clone(), compiled);
            }
            if rest.len() == before {
                return Err(format!(
                    "unresolvable constructor dependencies among {:?}",
                    rest.iter().map(|i| &i.0).collect::<Vec<_>>()
                ));
            }
            pending = rest;
        }
        Ok(world)
    }

    pub fn contract(&self, alias: &str) -> Result<&Compiled, String> {
        self.contracts.get(alias).map(|c| c.as_ref()).ok_or_else(|| format!("unknown contract alias `{alias}`"))
    }

    pub fn contracts(&self) -> impl Iterator<Item = (&String, &Compiled)> {
        self.contracts.iter().map(|(alias, c)| (alias, c.as_ref()))
    }

    pub fn state(&self, alias: &str, overrides: &BTreeMap<String, Arg>) -> Result<BTreeMap<String, ArtifactValue>, String> {
        let compiled = self.contract(alias)?;
        let mut state = compiled.initial_state()?;
        for (field, value) in overrides {
            if !state.contains_key(field) {
                return Err(format!("unknown state field `{field}` of `{alias}`"));
            }
            state.insert(field.clone(), value.resolve(self, None)?);
        }
        Ok(state)
    }

    /// A lock's script public key and, for a contract instance, its redeem script.
    pub fn lock(&self, lock: &Lock) -> Result<(ScriptPublicKey, Option<Vec<u8>>), String> {
        match lock {
            Lock::Instance { contract, state } => {
                let redeem = self.contract(contract)?.instance(&self.state(contract, state)?)?;
                Ok((script::p2sh(&redeem), Some(redeem)))
            }
            Lock::OpTrue => Ok((script::op_true(), None)),
            Lock::P2pk(n) => Ok((script::p2pk(&keys::xonly(*n)), None)),
            Lock::Spk(bytes) if bytes.len() >= 2 => {
                Ok((ScriptPublicKey::new(u16::from_be_bytes([bytes[0], bytes[1]]), bytes[2..].to_vec().into()), None))
            }
            Lock::Spk(_) => Err("script public key shorter than its version".to_string()),
        }
    }
}

/// A fully built transaction for one side.
#[derive(Clone, Debug)]
pub struct Concrete {
    pub tx: Transaction,
    pub utxos: Vec<UtxoEntry>,
    pub subject: usize,
}

struct TxSigner<'a> {
    tx: &'a Transaction,
    utxos: &'a [UtxoEntry],
    input: usize,
}

impl Signer for TxSigner<'_> {
    fn schnorr(&self, key: u8) -> Vec<u8> {
        let populated = PopulatedTransaction::new(self.tx, self.utxos.to_vec());
        let hash = calc_schnorr_signature_hash(&populated, self.input, SIG_HASH_ALL, &SigHashReusedValuesUnsync::new());
        let sig = SECP256K1.sign_schnorr_no_aux_rand(&Message::from_digest(hash.as_bytes()), &keys::keypair(key));
        let mut out = sig.as_ref().to_vec();
        out.push(SIG_HASH_ALL.to_u8());
        out
    }

    fn ecdsa(&self, key: u8) -> Vec<u8> {
        let populated = PopulatedTransaction::new(self.tx, self.utxos.to_vec());
        let hash = calc_ecdsa_signature_hash(&populated, self.input, SIG_HASH_ALL, &SigHashReusedValuesUnsync::new());
        let sig = SECP256K1.sign_ecdsa(&Message::from_digest(hash.as_bytes()), &keys::keypair(key).secret_key());
        let mut out = sig.serialize_compact().to_vec();
        out.push(SIG_HASH_ALL.to_u8());
        out
    }
}

fn apply_tamper(tamper: &Tamper, compiled: &Compiled, spk: &mut ScriptPublicKey, redeem: &mut Vec<u8>) {
    match tamper {
        Tamper::Reframe { widen, narrow } => {
            let layout = compiled.state_pushes();
            if layout.len() < 2 {
                return;
            }
            let (widen, narrow) = (widen % layout.len(), narrow % layout.len());
            let (hw, pw) = layout[widen];
            let (hn, pn) = layout[narrow];
            if widen == narrow || hw != 1 || hn != 1 || pn == 0 || pw > 0xff {
                return;
            }
            let (start, len) = compiled.state_span();
            let region = &redeem[start..start + len];
            let mut forged = Vec::with_capacity(len);
            let mut offset = 0;
            for (i, (header, payload)) in layout.iter().enumerate() {
                let data = &region[offset + header..offset + header + payload];
                offset += header + payload;
                if i == widen {
                    forged.extend([0x4c, data.len() as u8]);
                    forged.extend_from_slice(data);
                } else if i == narrow {
                    forged.extend(script::data_header(data.len() - 1));
                    forged.extend_from_slice(&data[..data.len() - 1]);
                } else {
                    forged.extend(script::data_header(data.len()));
                    forged.extend_from_slice(data);
                }
            }
            redeem.splice(start..start + len, forged);
            *spk = script::p2sh(redeem);
        }
        Tamper::Prepend(byte) => {
            redeem.insert(0, *byte);
            *spk = script::p2sh(redeem);
        }
        Tamper::SpkMismatch => {
            let mut other = redeem.clone();
            other.push(0x51);
            *spk = script::p2sh(&other);
        }
    }
}

pub fn apply_push_mutations(encoded: &[u8], mutations: &[PushMutation]) -> Vec<u8> {
    let Some(mut chunks) = script::pushes(encoded) else {
        return encoded.to_vec();
    };
    for mutation in mutations {
        if chunks.is_empty() {
            break;
        }
        let i = mutation.index % chunks.len();
        let data = chunks[i].data.clone();
        let replace = |data: Vec<u8>| Chunk { raw: script::push_minimal(&data), data };
        match &mutation.kind {
            PushKind::FlipBit(bit) if !data.is_empty() => {
                let mut data = data;
                let bit = bit % (data.len() * 8);
                data[bit / 8] ^= 1 << (bit % 8);
                chunks[i] = replace(data);
            }
            PushKind::FlipBit(_) => chunks[i] = replace(vec![0x01]),
            PushKind::Truncate(n) => chunks[i] = replace(data[..data.len().saturating_sub((*n).max(1))].to_vec()),
            PushKind::Extend(n) => {
                let mut data = data;
                data.extend(std::iter::repeat_n(0x5a, (*n).max(1)));
                chunks[i] = replace(data);
            }
            PushKind::Resize(n) => {
                let mut data = data;
                data.resize(*n, 0xa5);
                chunks[i] = replace(data);
            }
            PushKind::WidenNumber => chunks[i] = replace(script::widen_number(&data)),
            PushKind::WideHeader => chunks[i] = Chunk { raw: script::push_wide_header(&data), data },
            PushKind::ReplaceNumber(n) => chunks[i] = replace(script::encode_number(*n)),
            PushKind::ReplaceData(bytes) => chunks[i] = replace(bytes.clone()),
            PushKind::Drop => {
                chunks.remove(i);
            }
            PushKind::Duplicate => chunks.insert(i, chunks[i].clone()),
        }
    }
    chunks.into_iter().flat_map(|chunk| chunk.raw).collect()
}

/// Builds the scenario's transaction for one side.
pub fn concretize(scn: &Scenario, world: &World) -> Result<Concrete, String> {
    let mut inputs = Vec::with_capacity(scn.inputs.len());
    let mut utxos = Vec::with_capacity(scn.inputs.len());
    let mut redeems = Vec::with_capacity(scn.inputs.len());
    for (i, spec) in scn.inputs.iter().enumerate() {
        let (mut spk, mut redeem) = world.lock(&spec.lock)?;
        if let (Some(tamper), Some(redeem), Lock::Instance { contract, .. }) = (&spec.tamper, redeem.as_mut(), &spec.lock) {
            apply_tamper(tamper, world.contract(contract)?, &mut spk, redeem);
        }
        inputs.push(TransactionInput::new(
            TransactionOutpoint::new(TransactionId::from_bytes([i as u8 + 1; 32]), i as u32),
            Vec::new(),
            spec.sequence,
            0,
        ));
        utxos.push(UtxoEntry::new(spec.value, spk, 0, false, spec.covenant));
        redeems.push(redeem);
    }
    let mut outputs = Vec::with_capacity(scn.outputs.len());
    for spec in &scn.outputs {
        let (spk, _) = world.lock(&spec.lock)?;
        let covenant = spec.covenant.map(|(authorizing_input, covenant_id)| CovenantBinding { authorizing_input, covenant_id });
        outputs.push(TransactionOutput { value: spec.value, script_public_key: spk, covenant });
    }
    let mut tx = Transaction::new(1, inputs, outputs, scn.lock_time, Default::default(), 0, vec![]);

    let mut sigscripts = Vec::with_capacity(scn.inputs.len());
    for (i, spec) in scn.inputs.iter().enumerate() {
        let push_redeem = |script: &mut Vec<u8>| -> Result<(), String> {
            let redeem = redeems[i].as_ref().ok_or_else(|| format!("input {i} has no redeem script"))?;
            script.extend(script::push_with_header(redeem));
            Ok(())
        };
        let mut sigscript = Vec::new();
        match &spec.unlock {
            Unlock::Empty => {}
            Unlock::Redeem => push_redeem(&mut sigscript)?,
            Unlock::Call { entry, args } => {
                let Lock::Instance { contract, .. } = &spec.lock else {
                    return Err(format!("input {i} calls an entry but is not a contract instance"));
                };
                let signer = TxSigner { tx: &tx, utxos: &utxos, input: i };
                let signer: Option<&dyn Signer> = args.iter().any(Arg::contains_signature).then_some(&signer);
                let values = args.iter().map(|arg| arg.resolve(world, signer)).collect::<Result<Vec<_>, _>>()?;
                let encoded = world.contract(contract)?.encode_call(entry, &values)?;
                sigscript = if i == scn.subject { apply_push_mutations(&encoded, &scn.push_mutations) } else { encoded };
                push_redeem(&mut sigscript)?;
            }
        }
        sigscripts.push(sigscript);
    }
    for (input, sigscript) in tx.inputs.iter_mut().zip(sigscripts) {
        input.signature_script = sigscript;
    }
    Ok(Concrete { tx, utxos, subject: scn.subject })
}
