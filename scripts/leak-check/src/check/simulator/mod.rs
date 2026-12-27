//! Runs a program for a RISC-V (RV32IM) or Cortex-M0 chip and finds what
//! depends on a secret, as Valgrind does on x86-64 and arm64.

mod cortex_m0;
mod riscv;
mod word;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use super::report::Run;
use crate::{SETS, requests};
use cortex_m0::Flags;
use word::{Word, ZERO};

/// The program is at the start of the memory, and its stack at the end.
const MEMORY: usize = 8 << 20;

struct Machine {
    is_cortex_m0: bool,
    /// The addresses of the current instruction and of the next one.
    pc: u32,
    next: u32,
    r: [Word; 32],
    /// Only the Cortex-M0 has these.
    flags: Flags,
    memory: Vec<u8>,
    /// The bits of `memory` that depend on a secret.
    secret: Vec<u8>,
    /// Where each open call was made, and where it returns to.
    calls: Vec<(u32, u32)>,
    /// The instructions that depended on a secret, each with its open calls.
    reports: BTreeSet<Vec<u32>>,
    /// The number of the parameter set.
    set: u32,
    printed: String,
    /// Whether the tests passed, once they are over.
    passed: Option<bool>,
}

/// Runs the tests of one parameter set in the chip program at `path`.
pub fn run(path: &str, set: &'static str) -> Run {
    let file = fs::read(path).expect("could not read the chip program");
    let number = SETS.iter().position(|(name, _)| *name == set).unwrap();
    let mut machine = Machine::start(&file, number as u32);
    let passed = loop {
        if machine.is_cortex_m0 {
            machine.step_cortex_m0();
        } else {
            machine.step_riscv();
        }
        machine.pc = machine.next;
        if let Some(passed) = machine.passed {
            break passed;
        }
    };
    let (processor, size) = if machine.is_cortex_m0 {
        ("Cortex-M0", 2)
    } else {
        ("RISC-V", 4)
    };
    let mut places = locate(path, machine.reports.iter().flatten().copied().collect());
    for (address, calls) in &mut places {
        let Some(call) = calls.iter_mut().find(|call| call.is_in_crates()) else {
            continue;
        };
        if !call.has_line() {
            // The last line of the same function before it shows where it is
            let before = locate(path, (1..64).map(|i| address - i * size).collect());
            let same = |other: &Call| other.function == call.function && other.has_line();
            let before = before.into_values().rev().flatten().find(same);
            call.line = before.expect("no source line near a jump").line;
            call.function.insert_str(0, "after ");
        }
    }
    let reports = machine.reports.iter().map(|report| {
        let calls = report.iter().flat_map(|address| &places[address]);
        calls
            .map(|call| format!("{} at {}", call.function, call.line))
            .collect()
    });
    Run {
        set,
        processor,
        passed,
        printed: machine.printed,
        reports: reports.collect(),
    }
}

/// A function and the line in it, such as `/repository/crates/cm-mldsa/src/lib.rs:9`.
struct Call {
    function: String,
    line: String,
}

impl Call {
    fn is_in_crates(&self) -> bool {
        self.function.trim_start_matches('<').starts_with("cm_")
    }

    /// The compiler leaves the number out where it merged the code of several
    /// lines.
    fn has_line(&self) -> bool {
        !self.line.ends_with(":?") && !self.line.ends_with(":0")
    }
}

/// Asks addr2line for the function at each address. Where the compiler built
/// it into others, they follow.
fn locate(path: &str, addresses: BTreeSet<u32>) -> BTreeMap<u32, Vec<Call>> {
    let output = Command::new("addr2line")
        .args(["-a", "-f", "-i", "-C", "-e", path])
        .args(addresses.iter().map(|address| format!("{address:#x}")))
        .output()
        .expect("could not start addr2line");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines().map(String::from).peekable();
    let mut places = BTreeMap::new();
    for address in addresses {
        // The address comes first, then each function and its line
        lines.next().expect("addr2line failed");
        let mut calls = Vec::new();
        while let Some(function) = lines.next_if(|line| !line.starts_with("0x")) {
            let line = lines.next().unwrap();
            calls.push(Call { function, line });
        }
        places.insert(address, calls);
    }
    places
}

impl Machine {
    /// Loads an ELF file. The fields are listed in the System V ABI,
    /// chapters 4 and 5.
    fn start(file: &[u8], set: u32) -> Machine {
        let half = |at: usize| read::<2>(file, at) as usize;
        let word = |at: usize| read::<4>(file, at) as usize;
        let is_cortex_m0 = match half(18) {
            40 => true,
            243 => false,
            _ => panic!("not a program for Cortex-M0 or RISC-V"),
        };
        let mut memory = vec![0; MEMORY];
        for i in 0..half(44) {
            let header = word(28) + i * half(42);
            // Type 1 is a part to load. The memory after it is already zero
            if word(header) == 1 {
                let (from, to, length) = (word(header + 4), word(header + 8), word(header + 16));
                memory[to..to + length].copy_from_slice(&file[from..from + length]);
            }
        }
        let mut r = [ZERO; 32];
        let stack_pointer = if is_cortex_m0 { 13 } else { 2 };
        r[stack_pointer] = Word::public(MEMORY as u32);
        Machine {
            is_cortex_m0,
            pc: word(24) as u32 & !1,
            next: 0,
            r,
            flags: Flags::default(),
            memory,
            secret: vec![0; MEMORY],
            calls: Vec::new(),
            reports: BTreeSet::new(),
            set,
            printed: String::new(),
            passed: None,
        }
    }

    /// Reports that the current instruction depends on a secret.
    fn report(&mut self) {
        let calls = self.calls.iter().rev().map(|(from, _)| *from);
        self.reports
            .insert([self.pc].into_iter().chain(calls).collect());
    }

    fn load<const SIZE: usize>(&mut self, address: Word) -> Word {
        if address.secret != 0 {
            self.report();
        }
        Word {
            value: read::<SIZE>(&self.memory, address.value as usize),
            secret: read::<SIZE>(&self.secret, address.value as usize),
        }
    }

    fn store<const SIZE: usize>(&mut self, address: Word, word: Word) {
        if address.secret != 0 {
            self.report();
        }
        let bytes = address.value as usize..address.value as usize + SIZE;
        self.memory[bytes.clone()].copy_from_slice(&word.value.to_le_bytes()[..SIZE]);
        self.secret[bytes].copy_from_slice(&word.secret.to_le_bytes()[..SIZE]);
    }

    /// Goes to `target` if the condition holds.
    fn branch(&mut self, condition: Word, target: u32) {
        if condition.secret != 0 {
            self.report();
        }
        if condition.value == 1 {
            self.next = target;
        }
    }

    /// Goes to an address from a register. That can end the last open call.
    fn jump(&mut self, target: Word) {
        if target.secret != 0 {
            self.report();
        }
        self.next = target.value & !1;
        if self
            .calls
            .last()
            .is_some_and(|(_, back)| *back == self.next)
        {
            self.calls.pop();
        }
    }

    /// Carries out a request from `chip.rs`. Three registers hold it, and the
    /// first of them gets the answer.
    fn request(&mut self, first: usize) {
        let [request, start, length] = [0, 1, 2].map(|i| self.r[first + i].value);
        let bytes = start as usize..(start + length) as usize;
        let mut answer = 0;
        match request {
            requests::SECRET => self.secret[bytes].fill(0xff),
            requests::PUBLIC => self.secret[bytes].fill(0),
            requests::IS_SECRET => {
                answer = self.secret[bytes].iter().any(|&bits| bits != 0) as u32;
            }
            requests::SET => answer = self.set,
            requests::PRINT => self.printed += &String::from_utf8_lossy(&self.memory[bytes]),
            requests::PASSED => self.passed = Some(true),
            requests::FAILED => self.passed = Some(false),
            _ => panic!("unknown request {request}"),
        }
        self.r[first] = Word::public(answer);
    }
}

/// The number in `SIZE` bytes, lowest byte first.
fn read<const SIZE: usize>(bytes: &[u8], start: usize) -> u32 {
    let mut word = [0; 4];
    word[..SIZE].copy_from_slice(&bytes[start..start + SIZE]);
    u32::from_le_bytes(word)
}

/// `count` bits of `word`, from bit `start` on.
fn bits(word: u32, start: u32, count: u32) -> u32 {
    word >> start & ((1 << count) - 1)
}

/// The number in the lowest `size` bits, of which the highest is the sign.
fn signed(word: u32, size: u32) -> u32 {
    ((word << (32 - size)) as i32 >> (32 - size)) as u32
}
