//! Runs the tests under Valgrind, and sends it requests. It recognizes them by
//! instructions that do nothing on a real processor (see valgrind.h and
//! memcheck.h in its sources).

use std::arch::asm;
use std::env;
use std::hint::black_box;
use std::process::Command;

use super::report::Run;

/// Runs the tests of one parameter set in a copy of this program.
pub fn run(set: &'static str) -> Run {
    let output = Command::new("valgrind")
        .args(["--quiet", "--error-limit=no", "--fullpath-after="])
        .arg(env::current_exe().unwrap())
        .arg(set)
        .output()
        .expect("could not start Valgrind");
    let mut run = Run {
        set,
        processor: env::consts::ARCH,
        passed: output.status.success(),
        printed: String::new(),
        reports: Vec::new(),
    };
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        // `==12==    at 0x1399CC: name (/repository/crates/cm-mldsa/src/lib.rs:9)`
        if line.contains("    at 0x") {
            run.reports.push(vec![line.to_string()]);
        } else if line.contains("    by 0x") {
            run.reports.last_mut().unwrap().push(line.to_string());
        } else if !line.starts_with("==") {
            run.printed += &format!("{line}\n");
        }
    }
    run
}

const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
const GET_VBITS: usize = 0x4d43_0008;

fn request(code: usize, a: usize, b: usize, c: usize) {
    let arguments = [code, a, b, c, 0, 0];
    // SAFETY: outside Valgrind this changes nothing. Inside, it changes which
    // bytes count as secret, or copies those marks to the buffer at `b`.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") arguments.as_ptr(),
            inout("rdx") 0usize => _,
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") arguments.as_ptr(),
            inout("x3") 0usize => _,
        );
    }
}

/// Marks `bytes` as secret. Valgrind then reports every jump and every memory
/// address that depends on them.
pub fn secret(bytes: &mut [u8]) {
    let start = black_box(bytes.as_mut_ptr());
    request(MAKE_MEM_UNDEFINED, start as usize, bytes.len(), 0);
}

/// Marks `bytes` as public.
pub fn public(bytes: &[u8]) {
    let start = black_box(bytes.as_ptr().cast_mut());
    request(MAKE_MEM_DEFINED, start as usize, bytes.len(), 0);
}

/// Whether `bytes` depend on a secret, which shows that Valgrind followed it.
pub fn is_secret(bytes: &[u8]) -> bool {
    let mut marks = vec![0u8; bytes.len()];
    let start = black_box(marks.as_mut_ptr());
    request(
        GET_VBITS,
        bytes.as_ptr() as usize,
        start as usize,
        bytes.len(),
    );
    black_box(marks).iter().any(|&mark| mark != 0)
}
