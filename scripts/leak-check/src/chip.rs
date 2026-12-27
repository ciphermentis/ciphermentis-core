//! The program for a simulated chip, with its start and its requests to the
//! simulator. It takes the place of `check/valgrind.rs`.

use core::arch::asm;
use core::fmt::{self, Write};
use core::hint::black_box;
use core::panic::PanicInfo;

use crate::{SETS, planted_leak, requests};

/// Without an operating system, the program starts here.
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    planted_leak();
    let (_, run) = SETS[request(requests::SET, 0, 0)];
    run();
    loop {
        request(requests::PASSED, 0, 0);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = writeln!(Output, "{info}");
    loop {
        request(requests::FAILED, 0, 0);
    }
}

struct Output;

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        request(requests::PRINT, text.as_ptr() as usize, text.len());
        Ok(())
    }
}

fn request(code: u32, start: usize, length: usize) -> usize {
    let answer;
    // SAFETY: this asks an operating system for a service. The simulator takes
    // its place. It reads the bytes, or changes which of them count as secret.
    #[cfg(target_arch = "arm")]
    unsafe {
        asm!("svc 0", inout("r0") code => answer, in("r1") start, in("r2") length);
    }
    // SAFETY: as above.
    #[cfg(target_arch = "riscv32")]
    unsafe {
        asm!("ecall", inout("a0") code => answer, in("a1") start, in("a2") length);
    }
    answer
}

/// Marks `bytes` as secret. The simulator then reports every jump and every
/// memory address that depends on them.
pub fn secret(bytes: &mut [u8]) {
    let start = black_box(bytes.as_mut_ptr());
    request(requests::SECRET, start as usize, bytes.len());
}

/// Marks `bytes` as public.
pub fn public(bytes: &[u8]) {
    let start = black_box(bytes.as_ptr().cast_mut());
    request(requests::PUBLIC, start as usize, bytes.len());
}

/// Whether `bytes` depend on a secret, which shows that the simulator followed it.
pub fn is_secret(bytes: &[u8]) -> bool {
    request(requests::IS_SECRET, bytes.as_ptr() as usize, bytes.len()) == 1
}
