use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::Serialize;
use serde::de::DeserializeOwned;
use silverscript_abi::{ArtifactValue, SilAbiArtifact, SilContractArtifact, TypeArtifact};

/// Which compiler produced an artifact: `Old` is crates.io silverscript-lang 1.0.2, `New` is this workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Side {
    Old,
    New,
}

impl Side {
    pub const BOTH: [Side; 2] = [Side::Old, Side::New];
}

/// Converts between the identical serde shapes of the two `silverscript-abi` crates.
fn convert<T: Serialize, U: DeserializeOwned>(value: &T) -> Result<U, String> {
    serde_json::to_value(value).and_then(serde_json::from_value).map_err(|err| format!("abi conversion: {err}"))
}

/// A compiled single-contract artifact. `abi` is always the workspace view; encoding goes through the
/// producing compiler's own ABI crate.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub side: Side,
    pub abi: SilAbiArtifact,
    pub name: String,
    base: Option<silverscript_abi_base::SilAbiArtifact>,
    /// Whether this workspace's compiler emitted the framing guard: its lowered contract reads
    /// input state. `false` on the old side.
    guarded: bool,
    /// The constructor arguments it was compiled with.
    pub ctor: Vec<ArtifactValue>,
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "non-string panic".to_string())
}

pub fn compile(side: Side, source: &str, ctor: &[ArtifactValue], allow_return: bool) -> Result<Compiled, String> {
    compile_with_debug(side, source, ctor, allow_return, false)
}

/// [`compile`], with debug recording on or off. Debug recording must not change the script.
pub fn compile_with_debug(
    side: Side,
    source: &str,
    ctor: &[ArtifactValue],
    allow_return: bool,
    record_debug_infos: bool,
) -> Result<Compiled, String> {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<Compiled, String> {
        match side {
            Side::Old => {
                let args: Vec<silverscript_abi_base::ArtifactValue> = convert(&ctor.to_vec())?;
                let options =
                    silverscript_lang_base::compiler::CompileOptions { allow_entrypoint_return: allow_return, record_debug_infos };
                let base = silverscript_lang_base::compiler::compile_to_sil_abi_artifact_with_options(source, &args, options)
                    .map_err(|err| err.to_string())?;
                let abi: SilAbiArtifact = convert(&base)?;
                Compiled::new(side, abi, Some(base))
            }
            Side::New => {
                use silverscript_lang::compiler as c;
                let options = c::CompileOptions { allow_entrypoint_return: allow_return, record_debug_infos };
                // The steps of `compile_to_sil_abi_artifact_with_options`, kept apart to see the lowered contract.
                let contract = silverscript_lang::ast::parse_contract_ast(source).map_err(|err| err.to_string())?;
                if ctor.len() != contract.params.len() {
                    // The compiler's own error, word for word.
                    return c::compile_to_sil_abi_artifact_with_options(source, ctor, options)
                        .map_err(|err| err.to_string())
                        .and_then(|abi| Compiled::new(side, abi, None));
                }
                let args = ctor
                    .iter()
                    .zip(&contract.params)
                    .map(|(value, param)| c::artifact_value_to_expr(value, &param.type_ref, &contract))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| err.to_string())?;
                let compiled = c::compile_contract(source, &args, options).map_err(|err| err.to_string())?;
                let abi = c::sil_abi_artifact_from_compiled(&compiled, &args).map_err(|err| err.to_string())?;
                let mut out = Compiled::new(side, abi, None)?;
                out.guarded = reads_input_state(&compiled.ast);
                Ok(out)
            }
        }
    }));
    let mut compiled = outcome.unwrap_or_else(|payload| Err(format!("compiler panicked: {}", panic_message(payload))))?;
    compiled.ctor = ctor.to_vec();
    Ok(compiled)
}

impl Compiled {
    fn new(side: Side, abi: SilAbiArtifact, base: Option<silverscript_abi_base::SilAbiArtifact>) -> Result<Self, String> {
        if abi.contracts.len() != 1 {
            return Err(format!("expected one contract, found {}", abi.contracts.len()));
        }
        let name = abi.contracts.keys().next().expect("one contract").clone();
        Ok(Self { side, abi, name, base, guarded: false, ctor: Vec::new() })
    }

    pub fn contract(&self) -> &SilContractArtifact {
        &self.abi.contracts[&self.name]
    }

    pub fn bytecode(&self) -> &[u8] {
        &self.contract().compiled.bytecode
    }

    pub fn template_hash(&self) -> [u8; 32] {
        self.contract().compiled.template_hash
    }

    pub fn state_span(&self) -> (usize, usize) {
        let span = self.contract().compiled.state_span;
        (span.offset, span.len)
    }

    pub fn prefix(&self) -> &[u8] {
        &self.bytecode()[..self.state_span().0]
    }

    pub fn suffix(&self) -> &[u8] {
        let (offset, len) = self.state_span();
        &self.bytecode()[offset + len..]
    }

    pub fn entry_params(&self, entry: &str) -> Option<Vec<TypeArtifact>> {
        self.contract().entry(entry).map(|entry| entry.params.iter().map(|param| param.ty.clone()).collect())
    }

    pub fn encode_call(&self, entry: &str, args: &[ArtifactValue]) -> Result<Vec<u8>, String> {
        catch_unwind(AssertUnwindSafe(|| match &self.base {
            Some(base) => {
                let args: Vec<silverscript_abi_base::ArtifactValue> = convert(&args.to_vec())?;
                silverscript_abi_base::encode_contract_entry_sig_script(base, &self.name, entry, &args).map_err(|err| err.to_string())
            }
            None => {
                silverscript_abi::encode_contract_entry_sig_script(&self.abi, &self.name, entry, args).map_err(|err| err.to_string())
            }
        }))
        .unwrap_or_else(|payload| Err(format!("encoder panicked: {}", panic_message(payload))))
    }

    pub fn encode_state(&self, values: &BTreeMap<String, ArtifactValue>) -> Result<Vec<u8>, String> {
        match &self.base {
            Some(base) => {
                let values: BTreeMap<String, silverscript_abi_base::ArtifactValue> = convert(values)?;
                let state = &base.contracts[&self.name].runtime_state;
                silverscript_abi_base::encode_runtime_state_script(base, state, &values).map_err(|err| err.to_string())
            }
            None => silverscript_abi::encode_runtime_state_script(&self.abi, &self.contract().runtime_state, values)
                .map_err(|err| err.to_string()),
        }
    }

    pub fn decode_state(&self, region: &[u8]) -> Result<BTreeMap<String, ArtifactValue>, String> {
        match &self.base {
            Some(base) => {
                let state = &base.contracts[&self.name].runtime_state;
                let values = silverscript_abi_base::decode_runtime_state_script(base, state, region).map_err(|err| err.to_string())?;
                convert(&values)
            }
            None => silverscript_abi::decode_runtime_state_script(&self.abi, &self.contract().runtime_state, region)
                .map_err(|err| err.to_string()),
        }
    }

    pub fn initial_state(&self) -> Result<BTreeMap<String, ArtifactValue>, String> {
        let (offset, len) = self.state_span();
        self.decode_state(&self.bytecode()[offset..offset + len])
    }

    /// The contract's script with `state` in place of its constructor state.
    pub fn instance(&self, state: &BTreeMap<String, ArtifactValue>) -> Result<Vec<u8>, String> {
        let mut script = self.prefix().to_vec();
        script.extend(self.encode_state(state)?);
        script.extend_from_slice(self.suffix());
        Ok(script)
    }

    /// `(header_len, payload_len)` of every push in the canonical state region, in order.
    pub fn state_pushes(&self) -> Vec<(usize, usize)> {
        let (offset, len) = self.state_span();
        crate::script::pushes(&self.bytecode()[offset..offset + len])
            .map(|chunks| chunks.iter().map(|chunk| (chunk.raw.len() - chunk.data.len(), chunk.data.len())).collect())
            .unwrap_or_default()
    }

    /// Whether the script introspects another input's signature script. Every input state read
    /// does, and so does a templated output state check, which the guard does not touch.
    pub fn reads_foreign_state(&self) -> bool {
        crate::script::opcodes(self.bytecode()).contains(&kaspa_txscript::opcodes::codes::OpTxInputScriptSigSubstr)
    }

    /// Whether the framing guard is in this script, so that it may cost more than under 1.0.2.
    pub fn guarded(&self) -> bool {
        self.guarded
    }
}

/// Whether a lowered contract reads input state, the one construct the framing guard is emitted for.
/// Covenant declarations are lowered by then, so the reads they generate count.
fn reads_input_state(ast: &silverscript_lang::ast::ContractAst<'_>) -> bool {
    let json = serde_json::to_string(ast).expect("serialisable contract");
    json.contains("\"name\":\"readInputState\"") || json.contains("\"name\":\"readInputStateWithTemplate\"")
}
