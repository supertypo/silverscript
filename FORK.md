# This fork

This repository is a fork of [kaspanet/silverscript](https://github.com/kaspanet/silverscript).
The `silverscript-fork` branch is upstream v1.0.2 plus the changes below. Each change is its own
branch, and `silverscript-fork` merges them in this order.

1. `framing-guard`. A template hash pins the code and the length of a state region, but not the
   push framing of its fields. A foreign `readInputState` therefore pins the push header of every
   field against the template. A plain `readInputState` binds the input to its own P2SH script
   public key. A read form that skips the guard is a compile error.
2. `sigscript-base`. One state read computes the offset of the state region in the signature
   script once, and its fields share it.
3. `differential-harness`. The `differential/` crate compiles a corpus with this workspace and
   with the published silverscript-lang 1.0.2, and runs both on the Kaspa script engine.
4. `stack-slot-allocation`. The stack-slot allocation of upstream pull request #268, in four
   passes: consume-on-rebind, commutative operand scheduling, the entry layout reorder, and
   alt-stack homes with let rematerialization and consume-on-last-read. A replay verifies each
   plan. The plain path emits the entry unless the plan makes it strictly shorter. Debug
   recording keeps every pass, and the debugger shows a value that a pass consumed as
   unavailable.
5. `const-fold`. Integer arithmetic over literals and integer constants folds to one push,
   unrolled loop indices included. An operation that fails in the VM, such as an overflow or a
   division by zero, stays a run-time operation.
6. `op2drop`. Two dying values on top of the stack leave with one `Op2Drop`.
7. `byte-array-length-check`. A dynamic array parameter of one-byte elements skips the
   `size % 1 == 0` shape check, which always holds.

The language and the ABI artifact are unchanged. As in 1.0.2, debug recording never changes the
script, so the debug maps describe the deployed bytes. The debug info gains optional fields: a
binding id per stack slot and the stack layout of each step. The compiler emits different bytes,
so a template compiled here has a different template hash than one compiled upstream.

## The contract with upstream

Take one corpus case within the resource limits. Compare the script that this fork compiles
with the script that 1.0.2 compiles from the same source. The fork's script must hold three
properties:

- It gives the same verdict.
- It never rejects what 1.0.2 accepts.
- It never costs more script units, more peak stack or more bytes.

The framing guard is the one sanctioned exception. If a transaction forges the push framing of
a field, a contract that reads foreign input state can reject it where 1.0.2 accepts it. The
guard costs about 3 script units per byte of the state that it pins. The differential test
classifies each guard rejection, and `differential/fixtures/guard_baseline.json` holds the costs
of the contracts that read foreign state.

## Running the differential test

```bash
cargo test --release -p silverscript-differential --test differential
```

`DIFF_SCALE` multiplies the number of random cases, `DIFF_SEED` changes them, and `DIFF_FILTER`
keeps the contracts whose id contains the given text. The report goes to
`differential-report.md` and `differential-report.json` under `$CARGO_TARGET_TMPDIR/differential`.

`./check.sh test` runs the workspace tests with `--all-features`. The `debug-switches` feature
lets the tests force the fallback paths of the slot allocation. No other build enables it.

## Left out

Upstream pull request #255 records a compute-budget estimate in the ABI artifact. It is not here,
because it changes the artifact.
