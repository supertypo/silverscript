use std::io::{self, Write};

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{PopulatedTransaction, VerifiableTransaction};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;

use crate::scenario::Concrete;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Reject(String),
    /// The script hit a consensus resource limit rather than a semantic check.
    Resource(String),
    /// The case could not be built for this side.
    Invalid(String),
}

impl Verdict {
    pub fn is_accept(&self) -> bool {
        matches!(self, Verdict::Accept)
    }
}

#[derive(Clone, Debug)]
pub struct Run {
    pub verdict: Verdict,
    pub units: u64,
    pub peak_stack: usize,
    /// The engine's opcode log, one line per opcode, kept only on request.
    pub trace: Vec<String>,
}

impl Run {
    pub fn invalid(reason: String) -> Self {
        Run { verdict: Verdict::Invalid(reason), units: 0, peak_stack: 0, trace: Vec::new() }
    }
}

/// Reads the engine's per-opcode log to track the combined depth of both stacks.
struct StackMeter {
    line: Vec<u8>,
    peak: usize,
    keep: bool,
    lines: Vec<String>,
}

impl StackMeter {
    fn finish_line(&mut self) {
        let line = String::from_utf8_lossy(&self.line).into_owned();
        self.line.clear();
        if let Some(pos) = line.rfind(", astack: [") {
            let depth = line[pos..].matches("\"0x").count();
            self.peak = self.peak.max(depth);
        }
        if self.keep {
            self.lines.push(line);
        }
    }
}

impl Write for StackMeter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &byte in buf {
            if byte == b'\n' {
                self.finish_line();
            } else {
                self.line.push(byte);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn classify(err: &TxScriptError) -> Verdict {
    match err {
        TxScriptError::StackSizeExceeded(..)
        | TxScriptError::TooManyOperations(..)
        | TxScriptError::ScriptSize(..)
        | TxScriptError::ElementTooBig(..)
        | TxScriptError::ExceededCommittedScriptUnits { .. } => Verdict::Resource(format!("{err:?}")),
        _ => Verdict::Reject(format!("{err:?}")),
    }
}

pub fn execute(case: &Concrete, keep_trace: bool) -> Run {
    let reused = SigHashReusedValuesUnsync::new();
    let sig_cache = Cache::new(64);
    let populated = PopulatedTransaction::new(&case.tx, case.utxos.clone());
    let cov_ctx = match CovenantsContext::from_tx(&populated) {
        Ok(ctx) => ctx,
        Err(err) => {
            return Run { verdict: Verdict::Reject(format!("covenants: {err:?}")), units: 0, peak_stack: 0, trace: Vec::new() };
        }
    };
    let input = &case.tx.inputs[case.subject];
    let utxo = populated.utxo(case.subject).expect("subject utxo");
    let mut meter = StackMeter { line: Vec::new(), peak: 0, keep: keep_trace, lines: Vec::new() };
    let (result, units, final_depth) = {
        let mut vm = TxScriptEngine::from_transaction_input(
            &populated,
            input,
            case.subject,
            utxo,
            EngineCtx::new(&sig_cache).with_reused(&reused).with_covenants_ctx(&cov_ctx),
            EngineFlags::default(),
        )
        .with_opcode_execution_log_buffer(&mut meter);
        let result = vm.execute();
        let stacks = vm.stacks();
        (result, vm.used_script_units().0, stacks.dstack.len() + stacks.astack.len())
    };
    if !meter.line.is_empty() {
        meter.finish_line();
    }
    let verdict = match &result {
        Ok(()) => Verdict::Accept,
        Err(err) => classify(err),
    };
    Run { verdict, units, peak_stack: meter.peak.max(final_depth), trace: meter.lines }
}
