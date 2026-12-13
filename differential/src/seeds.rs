//! Valid spends per corpus contract, ported from the repository's own tests.
//!
//! The executed contract is always the alias `self`. Every seed must be accepted by both compilers.

mod dotk;

use crate::arg::Arg;
use crate::scenario::{COV_A, InputSpec, Lock, OutputSpec, Scenario, Unlock};

pub fn call(entry: &str, args: Vec<Arg>) -> Unlock {
    Unlock::Call { entry: entry.to_string(), args }
}

pub fn me() -> Lock {
    Lock::instance("self")
}

pub fn base(id: &str, name: &str) -> Scenario {
    Scenario::new(format!("seed/{name}")).contract("self", id, None)
}

pub fn bytes(byte: u8, len: usize) -> Arg {
    Arg::Bytes(vec![byte; len])
}

pub fn seeds(id: &str) -> Vec<Scenario> {
    match id {
        "harness/plain_reader" => plain_reader(id),
        "harness/template_reader" => template_reader(id),
        "dotk/v2_dotk_deed" => dotk::deed(id),
        "dotk/v2_dotk_commit" => dotk::commit(id),
        "dotk/v2_dotk_gap" => dotk::gap(id),
        "dotk/dotk_deed" => dotk::deed_v1(id),
        "dotk/dotk_gap" => dotk::gap_v1(id),
        _ => Vec::new(),
    }
}

fn plain_reader(id: &str) -> Vec<Scenario> {
    let peer_state = || {
        Lock::with_state(
            "self",
            [
                ("a", Arg::Byte(0x07)),
                ("b", Arg::Int(300)),
                ("c", bytes(0xaa, 32)),
                ("d", Arg::Bool(false)),
                ("e", Arg::Bytes(vec![1, 2])),
            ],
        )
    };
    let peer = base(id, "peer")
        .input(InputSpec::new(
            me(),
            call("peer", vec![Arg::Int(1), Arg::Byte(0x07), Arg::Int(300), bytes(0xaa, 32), Arg::Bool(false), Arg::Bytes(vec![1, 2])]),
        ))
        .input(InputSpec::new(peer_state(), Unlock::Redeem))
        .output(OutputSpec::new(Lock::OpTrue, 5_000));
    let peer_at_zero = base(id, "peer-subject-second")
        .input(InputSpec::new(peer_state(), Unlock::Redeem))
        .input(InputSpec::new(
            me(),
            call("peer", vec![Arg::Int(0), Arg::Byte(0x07), Arg::Int(300), bytes(0xaa, 32), Arg::Bool(false), Arg::Bytes(vec![1, 2])]),
        ))
        .output(OutputSpec::new(Lock::OpTrue, 5_000))
        .subject(1);
    let sum = base(id, "sum")
        .input(InputSpec::new(me(), call("sum", vec![Arg::Int(1), Arg::Int(0)])).covenant(COV_A))
        .input(InputSpec::new(peer_state(), Unlock::Redeem).covenant(COV_A))
        .output(
            OutputSpec::new(Lock::with_state("self", [("b", Arg::Int(302)), ("c", bytes(0xaa, 32)), ("d", Arg::Bool(false))]), 10_000)
                .bound(0, COV_A),
        );
    let bump = base(id, "bump")
        .input(InputSpec::new(me(), call("bump", vec![Arg::Int(5)])).covenant(COV_A))
        .output(OutputSpec::new(Lock::with_state("self", [("b", Arg::Int(7))]), 10_000).bound(0, COV_A));
    vec![peer, peer_at_zero, sum, bump]
}

fn template_reader(id: &str) -> Vec<Scenario> {
    let target = "harness/template_target";
    let foreign = || {
        Lock::with_state(
            target,
            [("flag", Arg::Byte(0x5a)), ("count", Arg::Int(-70_000)), ("key", bytes(0xc3, 32)), ("tag", Arg::Bytes(vec![9, 8]))],
        )
    };
    let read = base(id, "read")
        .contract(target, target, None)
        .input(InputSpec::new(
            me(),
            call("read", vec![Arg::Int(1), Arg::Byte(0x5a), Arg::Int(-70_000), bytes(0xc3, 32), Arg::Bytes(vec![9, 8])]),
        ))
        .input(InputSpec::new(foreign(), call("noop", vec![])))
        .output(OutputSpec::new(Lock::OpTrue, 5_000));
    let record = base(id, "record")
        .contract(target, target, None)
        .input(InputSpec::new(me(), call("record", vec![Arg::Int(1)])).covenant(COV_A))
        .input(InputSpec::new(foreign(), Unlock::Redeem))
        .output(OutputSpec::new(Lock::with_state("self", [("seen", Arg::Int(-70_000))]), 10_000).bound(0, COV_A));
    vec![read, record]
}
