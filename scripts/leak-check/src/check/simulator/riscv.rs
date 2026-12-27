//! The instructions of a RISC-V chip with RV32IM. The numbers are those in the
//! RISC-V Instruction Set Manual, volume I, chapter "Instruction Set Listings".

use super::word::{ONE, Word, ZERO};
use super::{Machine, bits, signed};

impl Machine {
    pub fn step_riscv(&mut self) {
        let code = super::read::<4>(&self.memory, self.pc as usize);
        self.next = self.pc + 4;
        let back = self.next;
        let [d, first, second] = [7, 15, 20].map(|start| bits(code, start, 5) as usize);
        let (a, b) = (self.r[first], self.r[second]);
        let function = bits(code, 12, 3);
        let constant = signed(code >> 20, 12);
        let result = match code & 0x7f {
            // LUI and AUIPC
            0x37 => Word::public(code & !0xfff),
            0x17 => Word::public(self.pc.wrapping_add(code & !0xfff)),
            // JAL and JALR
            0x6f => {
                let distance = bits(code, 31, 1) << 20
                    | bits(code, 12, 8) << 12
                    | bits(code, 20, 1) << 11
                    | bits(code, 21, 10) << 1;
                self.next = self.pc.wrapping_add(signed(distance, 21));
                if d != 0 {
                    self.calls.push((self.pc, back));
                }
                Word::public(back)
            }
            0x67 => {
                self.jump(a.plus(constant));
                if d != 0 {
                    self.calls.push((self.pc, back));
                }
                Word::public(back)
            }
            // BEQ, BNE, BLT, BGE, BLTU and BGEU
            0x63 => {
                let distance = bits(code, 31, 1) << 12
                    | bits(code, 7, 1) << 11
                    | bits(code, 25, 6) << 5
                    | bits(code, 8, 4) << 1;
                let holds = match function >> 1 {
                    0 => a.equals(b),
                    2 => a.is_less(b),
                    _ => a.is_below(b),
                };
                let target = self.pc.wrapping_add(signed(distance, 13));
                self.branch(holds ^ Word::public(function & 1), target);
                // The way it went shows which numbers are equal. If one of them
                // is public, the compiler goes on with the other as public
                if function >> 1 == 0 && holds.value == 1 {
                    self.r[first].secret &= b.secret;
                    self.r[second].secret &= a.secret;
                }
                return;
            }
            // LB, LH, LW, LBU and LHU
            0x03 => {
                let address = a.plus(constant);
                match function {
                    0 => self.load::<1>(address).map(|word| signed(word, 8)),
                    1 => self.load::<2>(address).map(|word| signed(word, 16)),
                    2 => self.load::<4>(address),
                    4 => self.load::<1>(address),
                    _ => self.load::<2>(address),
                }
            }
            // SB, SH and SW
            0x23 => {
                let distance = signed(bits(code, 25, 7) << 5 | bits(code, 7, 5), 12);
                let address = a.plus(distance);
                return match function {
                    0 => self.store::<1>(address, b),
                    1 => self.store::<2>(address, b),
                    _ => self.store::<4>(address, b),
                };
            }
            // Calculations with a constant or with two registers
            0x13 => self.calculate_riscv(
                function,
                a,
                Word::public(constant),
                code >> 30 == 1 && function == 5,
            ),
            0x33 if code >> 25 == 1 => self.multiply(function, a, b),
            0x33 => self.calculate_riscv(function, a, b, code >> 30 == 1),
            // FENCE only orders memory accesses
            0x0f => return,
            // ECALL
            0x73 if code == 0x73 => return self.request(10),
            _ => panic!("unknown instruction at {:#x}", self.pc),
        };
        // Register 0 is always zero
        if d != 0 {
            self.r[d] = result;
        }
    }

    /// ADD, SLL, SLT, SLTU, XOR, SRL, OR and AND, or SUB and SRA for the others.
    fn calculate_riscv(&mut self, function: u32, a: Word, b: Word, other: bool) -> Word {
        match function {
            0 if other => a.add(!b, ONE).0,
            0 => a.add(b, ZERO).0,
            2 => a.is_less(b),
            3 => a.is_below(b),
            4 => a ^ b,
            6 => a | b,
            7 => a & b,
            _ => {
                let by = b.value & 31;
                let mut result = a.map(|word| match function {
                    1 => word << by,
                    _ if other => (word as i32 >> by) as u32,
                    _ => word >> by,
                });
                if b.secret & 31 != 0 {
                    result.secret = u32::MAX;
                }
                result
            }
        }
    }

    /// MUL, MULH, MULHSU, MULHU, DIV, DIVU, REM and REMU.
    fn multiply(&mut self, function: u32, a: Word, b: Word) -> Word {
        if function == 0 {
            return a.times(b);
        }
        let is_secret = a.secret | b.secret != 0;
        // How long a division takes can depend on the numbers
        if function >= 4 && is_secret {
            self.report();
        }
        let (a, b) = (a.value, b.value);
        let high = |product: i64| (product >> 32) as u32;
        let value = match function {
            1 => high(a as i32 as i64 * b as i32 as i64),
            2 => high(a as i32 as i64 * b as i64),
            3 => ((a as u64 * b as u64) >> 32) as u32,
            // What the manual sets for a division by 0
            4 | 5 if b == 0 => u32::MAX,
            6 | 7 if b == 0 => a,
            4 => (a as i32).wrapping_div(b as i32) as u32,
            5 => a / b,
            6 => (a as i32).wrapping_rem(b as i32) as u32,
            _ => a % b,
        };
        Word {
            value,
            secret: if is_secret { u32::MAX } else { 0 },
        }
    }
}
