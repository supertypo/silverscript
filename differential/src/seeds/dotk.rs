//! The dotk.name registry covenants, as published in supertypo/dotk-covenants. Constructor values are
//! in fixtures/corpus.json; the deed and commit templates are the manifest's own instances.

use crate::arg::Arg;
use crate::scenario::{COV_A, InputSpec, Lock, OutputSpec, Scenario, Unlock};

use super::{base, bytes, call, me};

const DEED: &str = "dotk/v2_dotk_deed";
const COMMIT: &str = "dotk/v2_dotk_commit";
const V2: (&str, &str) = ("dotk/v2_dotk_gap", DEED);
const V1: (&str, &str) = ("dotk/dotk_gap", "dotk/dotk_deed");
const DOMAIN: &[u8] = b"dotk.name/commit";
const BOND: u64 = 2_000;
const GAP_VALUE: u64 = 1_500;

fn name() -> Arg {
    Arg::Bytes(b"abc".to_vec())
}

fn key() -> Arg {
    Arg::Blake3(vec![name()])
}

fn stored_name() -> Arg {
    Arg::Concat(vec![name(), bytes(0, 29)])
}

fn owner() -> Arg {
    bytes(0x42, 32)
}

fn salt() -> Arg {
    bytes(0x55, 32)
}

fn funder_spk() -> Arg {
    Arg::Spk(Box::new(Lock::P2pk(0)))
}

fn with_templates(scn: Scenario) -> Scenario {
    scn.contract(DEED, DEED, None).contract(COMMIT, COMMIT, None)
}

fn minted_deed() -> Lock {
    Lock::with_state(DEED, [("key", key()), ("ownerType", Arg::Byte(3)), ("owner", owner()), ("name", stored_name())])
}

pub fn deed(id: &str) -> Vec<Scenario> {
    let transfer = base(id, "transfer")
        .input(
            InputSpec::new(me(), call("transfer", vec![Arg::Byte(0), Arg::Pubkey(1), Arg::Array(vec![Arg::Sig(0)]), Arg::Int(0)]))
                .covenant(COV_A)
                .value(BOND),
        )
        .output(OutputSpec::new(Lock::with_state("self", [("owner", Arg::Pubkey(1))]), BOND).bound(0, COV_A));
    let transfer_to_script = base(id, "transfer-to-script-hash")
        .input(
            InputSpec::new(me(), call("transfer", vec![Arg::Byte(3), bytes(0x24, 32), Arg::Array(vec![Arg::Sig(0)]), Arg::Int(0)]))
                .covenant(COV_A)
                .value(BOND),
        )
        .output(
            OutputSpec::new(Lock::with_state("self", [("ownerType", Arg::Byte(3)), ("owner", bytes(0x24, 32))]), BOND).bound(0, COV_A),
        );
    vec![transfer, transfer_to_script, merge_tx(id, "release", 1, V2, "dotk/v2_dotk_gap", "self", release())]
}

/// The three-seat exit: the lower gap merges at 0, the deed releases or is evicted at 1, the upper
/// gap is absorbed at 2. `gap` and `deed` are aliases, `self` for the executed one.
fn merge_tx(id: &str, name: &str, subject: usize, ids: (&str, &str), gap: &str, deed: &str, deed_seat: Unlock) -> Scenario {
    let (gap_id, deed_id) = ids;
    let mut scn = base(id, name);
    if gap != "self" {
        scn = scn.contract(gap, gap_id, None);
    }
    if deed != "self" {
        scn = scn.contract(deed, deed_id, None);
    }
    scn.input(InputSpec::new(Lock::with_state(gap, [("hi", key())]), call("merge", vec![])).covenant(COV_A).value(GAP_VALUE))
        .input(InputSpec::new(Lock::instance(deed), deed_seat).covenant(COV_A).value(BOND).sequence(5))
        .input(InputSpec::new(Lock::with_state(gap, [("lo", key())]), call("absorbed", vec![])).covenant(COV_A).value(GAP_VALUE))
        .output(OutputSpec::new(Lock::instance(gap), GAP_VALUE).bound(0, COV_A))
        .output(OutputSpec::new(Lock::P2pk(2), BOND + GAP_VALUE))
        .subject(subject)
}

fn release() -> Unlock {
    call("release", vec![Arg::Array(vec![Arg::Sig(0)]), Arg::Int(0)])
}

fn commitment() -> Arg {
    Arg::Blake3(vec![Arg::Bytes(DOMAIN.to_vec()), name(), Arg::Byte(3), owner(), funder_spk(), bytes(0, 32), salt()])
}

/// A registration: the gap at 0 runs `register`, the aged commit at 1 runs its own `register`.
fn register_tx(id: &str, name_: &str, subject: usize, gap: &str, commit: &str) -> Scenario {
    let mut scn = with_templates(base(id, name_));
    if gap != "self" {
        scn = scn.contract(gap, "dotk/v2_dotk_gap", None);
    }
    let commit_lock = Lock::with_state(
        commit,
        [
            ("commitment", commitment()),
            ("funder", Arg::Blake3(vec![funder_spk()])),
            ("registry", Arg::Bytes(COV_A.as_bytes().to_vec())),
        ],
    );
    let prefix = Arg::TemplatePrefix(DEED.into());
    let suffix = Arg::TemplateSuffix(DEED.into());
    let gap_args =
        vec![name(), Arg::Byte(3), owner(), salt(), funder_spk(), bytes(0, 32), Arg::Int(1), prefix.clone(), suffix.clone()];
    let commit_args = vec![name(), Arg::Byte(3), owner(), funder_spk(), bytes(0, 32), salt(), Arg::Int(2), prefix, suffix];
    scn.input(InputSpec::new(Lock::instance(gap), call("register", gap_args)).covenant(COV_A).value(GAP_VALUE))
        .input(InputSpec::new(commit_lock, call("register", commit_args)).value(3_000).sequence(10))
        .input(InputSpec::new(Lock::P2pk(0), Unlock::Empty))
        .output(OutputSpec::new(minted_deed(), BOND).bound(0, COV_A))
        .output(OutputSpec::new(Lock::with_state(gap, [("hi", key())]), GAP_VALUE).bound(0, COV_A))
        .output(OutputSpec::new(Lock::with_state(gap, [("lo", key())]), GAP_VALUE).bound(0, COV_A))
        .output(OutputSpec::new(Lock::P2pk(2), 3_000))
        .subject(subject)
        .lock_time(200)
}

pub fn commit(id: &str) -> Vec<Scenario> {
    let refund = base(id, "refund")
        .input(InputSpec::new(me(), call("refund", vec![funder_spk(), Arg::Int(1), Arg::Int(0)])).value(3_000))
        .input(InputSpec::new(Lock::P2pk(0), Unlock::Empty))
        .output(OutputSpec::new(Lock::P2pk(0), 12_900));
    vec![refund, register_tx(id, "register", 1, "gap", "self")]
}

pub fn gap(id: &str) -> Vec<Scenario> {
    let set_root = base(id, "setRoot")
        .input(
            InputSpec::new(
                Lock::with_state("self", [("next", Arg::Int(0))]),
                call("setRoot", vec![bytes(0x99, 32), Arg::Int(4), Arg::Int(1)]),
            )
            .covenant(COV_A)
            .value(GAP_VALUE),
        )
        .input(InputSpec::new(Lock::P2pk(1), Unlock::Empty))
        .output(
            OutputSpec::new(
                Lock::with_state("self", [("root", bytes(0x99, 32)), ("count", Arg::Int(4)), ("next", Arg::Int(0))]),
                GAP_VALUE,
            )
            .bound(0, COV_A),
        )
        .lock_time(100);

    let leaf = Arg::Concat(vec![key(), Arg::Byte(3), name(), Arg::Byte(3), owner()]);
    let root = Arg::Blake3(vec![Arg::Bytes(vec![0]), leaf.clone()]);
    let frontier = |extra: Vec<(&'static str, Arg)>| {
        let mut state = vec![("root", root.clone()), ("count", Arg::Int(1)), ("next", Arg::Int(0))];
        state.extend(extra);
        Lock::with_state("self", state)
    };
    let migrate = with_templates(base(id, "migrate"))
        .input(
            InputSpec::new(
                frontier(vec![]),
                call("migrate", vec![leaf, Arg::Bytes(vec![]), Arg::TemplatePrefix(DEED.into()), Arg::TemplateSuffix(DEED.into())]),
            )
            .covenant(COV_A)
            .value(GAP_VALUE)
            .sequence(5),
        )
        .output(OutputSpec::new(frontier(vec![("hi", key()), ("next", Arg::Int(1))]), GAP_VALUE).bound(0, COV_A))
        .output(OutputSpec::new(minted_deed(), BOND).bound(0, COV_A))
        .output(OutputSpec::new(frontier(vec![("lo", key()), ("next", Arg::Int(1))]), GAP_VALUE).bound(0, COV_A));

    vec![
        set_root,
        migrate,
        register_tx(id, "register", 0, "self", COMMIT),
        merge_tx(id, "merge", 0, V2, "self", DEED, release()),
        merge_tx(id, "absorbed", 2, V2, "self", DEED, release()),
    ]
}

/// Version 1 of the registry: a pending deed is minted by `split` and activated by its claimant.
pub fn deed_v1(id: &str) -> Vec<Scenario> {
    let transfer = base(id, "transfer")
        .input(
            InputSpec::new(me(), call("transfer", vec![Arg::Byte(0), Arg::Pubkey(1), Arg::Array(vec![Arg::Sig(0)]), Arg::Int(0)]))
                .covenant(COV_A)
                .value(BOND),
        )
        .output(OutputSpec::new(Lock::with_state("self", [("owner", Arg::Pubkey(1))]), BOND).bound(0, COV_A));
    let claim = Arg::Blake3(vec![name(), Arg::Byte(0x86), owner()]);
    let activate = base(id, "activate")
        .input(
            InputSpec::new(
                Lock::with_state("self", [("status", Arg::Byte(1)), ("owner", claim.clone()), ("name", bytes(0, 32))]),
                call("activate", vec![name(), Arg::Byte(0x86), owner()]),
            )
            .covenant(COV_A)
            .value(BOND + 500),
        )
        .output(
            OutputSpec::new(
                Lock::with_state("self", [("ownerType", Arg::Byte(0x86)), ("owner", owner()), ("name", stored_name())]),
                BOND,
            )
            .bound(0, COV_A),
        )
        .output(OutputSpec::new(Lock::P2pk(2), 3_000));
    let mut evict = merge_tx(id, "evict", 1, V1, "dotk/dotk_gap", "self", call("evict", vec![]));
    evict.inputs[1].lock = Lock::with_state("self", [("status", Arg::Byte(1)), ("owner", claim), ("name", bytes(0, 32))]);
    vec![transfer, activate, merge_tx(id, "release", 1, V1, "dotk/dotk_gap", "self", release()), evict]
}

pub fn gap_v1(id: &str) -> Vec<Scenario> {
    let deed = "dotk/dotk_deed";
    let split = base(id, "split")
        .contract(deed, deed, None)
        .input(
            InputSpec::new(
                me(),
                call("split", vec![key(), owner(), Arg::TemplatePrefix(deed.into()), Arg::TemplateSuffix(deed.into())]),
            )
            .covenant(COV_A)
            .value(GAP_VALUE),
        )
        .output(OutputSpec::new(Lock::with_state("self", [("hi", key())]), GAP_VALUE).bound(0, COV_A))
        .output(OutputSpec::new(Lock::with_state("self", [("lo", key())]), GAP_VALUE).bound(0, COV_A))
        .output(
            OutputSpec::new(
                Lock::with_state(
                    deed,
                    [
                        ("status", Arg::Byte(1)),
                        ("key", key()),
                        ("ownerType", Arg::Byte(0)),
                        ("owner", owner()),
                        ("name", bytes(0, 32)),
                    ],
                ),
                BOND + 500,
            )
            .bound(0, COV_A),
        );
    vec![split, merge_tx(id, "merge", 0, V1, "self", deed, release()), merge_tx(id, "absorbed", 2, V1, "self", deed, release())]
}
