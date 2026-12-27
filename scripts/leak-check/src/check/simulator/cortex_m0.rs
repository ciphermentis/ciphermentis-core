//! The instructions of the Cortex-M0. The numbers are those in the ARMv6-M
//! Architecture Reference Manual, chapter A5.

use super::word::{ONE, Word, ZERO};
use super::{Machine, bits, signed};

const SP: usize = 13;
const LR: usize = 14;
const PC: usize = 15;

/// What the last calculation left for the conditional branches.
pub struct Flags {
    negative: Word,
    zero: Word,
    carry: Word,
    overflow: Word,
    /// The numbers, if it was a comparison. They say more about what is secret.
    compared: Option<(Word, Word)>,
}

impl Default for Flags {
    fn default() -> Flags {
        Flags {
            negative: ZERO,
            zero: ZERO,
            carry: ZERO,
            overflow: ZERO,
            compared: None,
        }
    }
}

impl Machine {
    pub fn step_cortex_m0(&mut self) {
        let code = self.fetch_half(self.pc);
        self.next = self.pc + 2;
        // Read as a register, the program counter is two instructions ahead
        let ahead = self.pc + 4;
        self.r[PC] = Word::public(ahead);
        // Where most instructions have their registers and constants
        let [d, n, m] = [0, 3, 6].map(|start| bits(code, start, 3) as usize);
        let t = bits(code, 8, 3) as usize;
        let small = bits(code, 6, 5);
        let large = bits(code, 0, 8);
        match code >> 11 {
            // LSL, LSR and ASR by a constant. To the right, 0 means 32
            kind @ 0..=2 => {
                let by = if kind > 0 && small == 0 { 32 } else { small };
                self.r[d] = self.shift(kind, self.r[n], Word::public(by));
            }
            // ADD and SUB with a register or a constant
            3 => {
                let is_constant = bits(code, 10, 1) == 1;
                let other = if is_constant {
                    Word::public(m as u32)
                } else {
                    self.r[m]
                };
                self.r[d] = match bits(code, 9, 1) {
                    0 => self.add(self.r[n], other, ZERO),
                    _ => self.subtract(self.r[n], other),
                };
            }
            // MOV, CMP, ADD and SUB with a constant
            4 => self.r[t] = self.result(Word::public(large)),
            5 => _ = self.subtract(self.r[t], Word::public(large)),
            6 => self.r[t] = self.add(self.r[t], Word::public(large), ZERO),
            7 => self.r[t] = self.subtract(self.r[t], Word::public(large)),
            8 if bits(code, 10, 1) == 0 => self.r[d] = self.calculate(bits(code, 6, 4), d, n),
            // ADD, CMP, MOV, BX and BLX with any register
            8 => {
                let d = d | (bits(code, 7, 1) as usize) << 3;
                let word = self.r[bits(code, 3, 4) as usize];
                match bits(code, 8, 2) {
                    0 => self.set(d, self.r[d].add(word, ZERO).0),
                    1 => _ = self.subtract(self.r[d], word),
                    2 => self.set(d, word),
                    _ => {
                        let back = self.next;
                        self.jump(word);
                        if bits(code, 7, 1) == 1 {
                            self.link(back);
                        }
                    }
                }
            }
            // LDR from a constant next to the code
            9 => self.r[t] = self.load::<4>(Word::public((ahead & !3) + large * 4)),
            // STR, STRH, STRB, LDRSB, LDR, LDRH, LDRB and LDRSH
            10 | 11 => {
                let address = self.r[n].add(self.r[m], ZERO).0;
                match bits(code, 9, 3) {
                    0 => self.store::<4>(address, self.r[d]),
                    1 => self.store::<2>(address, self.r[d]),
                    2 => self.store::<1>(address, self.r[d]),
                    3 => self.r[d] = self.load::<1>(address).map(|word| signed(word, 8)),
                    4 => self.r[d] = self.load::<4>(address),
                    5 => self.r[d] = self.load::<2>(address),
                    6 => self.r[d] = self.load::<1>(address),
                    _ => self.r[d] = self.load::<2>(address).map(|word| signed(word, 16)),
                }
            }
            // STR, LDR, STRB, LDRB, STRH and LDRH with a constant
            12 => self.store::<4>(self.r[n].plus(small * 4), self.r[d]),
            13 => self.r[d] = self.load::<4>(self.r[n].plus(small * 4)),
            14 => self.store::<1>(self.r[n].plus(small), self.r[d]),
            15 => self.r[d] = self.load::<1>(self.r[n].plus(small)),
            16 => self.store::<2>(self.r[n].plus(small * 2), self.r[d]),
            17 => self.r[d] = self.load::<2>(self.r[n].plus(small * 2)),
            // STR and LDR on the stack
            18 => self.store::<4>(self.r[SP].plus(large * 4), self.r[t]),
            19 => self.r[t] = self.load::<4>(self.r[SP].plus(large * 4)),
            // ADR, and ADD with the stack pointer
            20 => self.r[t] = Word::public((ahead & !3) + large * 4),
            21 => self.r[t] = self.r[SP].plus(large * 4),
            22 | 23 => self.miscellaneous(code, d, n),
            // STM and LDM
            24 => {
                self.r[t] = self.store_many(self.r[t], large);
            }
            25 => {
                let end = self.load_many(self.r[t], large);
                if bits(code, t as u32, 1) == 0 {
                    self.r[t] = end;
                }
            }
            26 | 27 => match bits(code, 8, 4) {
                14 => panic!("the chip program stopped at {:#x}", self.pc),
                // SVC
                15 => self.request(0),
                condition => {
                    let target = ahead.wrapping_add(signed(large, 8) << 1);
                    self.branch(self.holds(condition), target);
                }
            },
            // B
            28 => self.next = ahead.wrapping_add(signed(code, 11) << 1),
            30 => {
                let second = self.fetch_half(self.pc + 2);
                self.next = self.pc + 4;
                if bits(second, 14, 2) == 3 && bits(second, 12, 1) == 1 {
                    // BL. Two bits of the distance are stored in another form
                    let sign = bits(code, 10, 1);
                    let high = bits(second, 13, 1) ^ sign ^ 1;
                    let low = bits(second, 11, 1) ^ sign ^ 1;
                    let distance = sign << 23
                        | high << 22
                        | low << 21
                        | bits(code, 0, 10) << 11
                        | bits(second, 0, 11);
                    self.link(self.next);
                    self.next = self.next.wrapping_add(signed(distance, 24) << 1);
                } else if code != 0xf3bf {
                    // The others are DMB, DSB and ISB, which only order memory accesses
                    panic!("unknown instruction at {:#x}", self.pc);
                }
            }
            _ => panic!("unknown instruction at {:#x}", self.pc),
        }
    }

    fn fetch_half(&self, address: u32) -> u32 {
        super::read::<2>(&self.memory, address as usize)
    }

    /// Writes any register. A new program counter is a jump.
    fn set(&mut self, d: usize, word: Word) {
        if d == PC {
            self.jump(word);
        } else {
            self.r[d] = word;
        }
    }

    /// Opens a call that returns to `back`.
    fn link(&mut self, back: u32) {
        self.calls.push((self.pc, back));
        self.r[LR] = Word::public(back | 1);
    }

    /// The instructions with two low registers. Returns the new first one.
    fn calculate(&mut self, operation: u32, d: usize, m: usize) -> Word {
        // XOR and SBC of a register with itself do not depend on its number
        let (a, b) = if d == m && matches!(operation, 1 | 6) {
            (ZERO, ZERO)
        } else {
            (self.r[d], self.r[m])
        };
        match operation {
            0 => self.result(a & b),
            1 => self.result(a ^ b),
            2..=4 => self.shift(operation - 2, a, b),
            5 => self.add(a, b, self.flags.carry),
            6 => self.add(a, !b, self.flags.carry),
            7 => self.shift(3, a, b),
            9 => self.subtract(ZERO, b),
            12 => self.result(a | b),
            13 => self.result(a.times(b)),
            14 => self.result(a & !b),
            15 => self.result(!b),
            // TST, CMP and CMN only set the flags
            _ => {
                match operation {
                    8 => self.result(a & b),
                    10 => self.subtract(a, b),
                    _ => self.add(a, b, ZERO),
                };
                a
            }
        }
    }

    fn miscellaneous(&mut self, code: u32, d: usize, n: usize) {
        let list = bits(code, 0, 8);
        match bits(code, 8, 4) {
            // ADD and SUB for the stack pointer
            0 => {
                let size = bits(code, 0, 7) * 4;
                let change = if bits(code, 7, 1) == 0 {
                    size
                } else {
                    size.wrapping_neg()
                };
                self.r[SP] = self.r[SP].plus(change);
            }
            // SXTH, SXTB, UXTH and UXTB
            2 => {
                self.r[d] = match bits(code, 6, 2) {
                    0 => self.r[n].map(|word| signed(word, 16)),
                    1 => self.r[n].map(|word| signed(word, 8)),
                    2 => self.r[n].map(|word| word & 0xffff),
                    _ => self.r[n].map(|word| word & 0xff),
                };
            }
            // PUSH
            kind @ (4 | 5) => {
                let count = list.count_ones() + (kind & 1);
                self.r[SP] = self.r[SP].plus((count * 4).wrapping_neg());
                let end = self.store_many(self.r[SP], list);
                if kind == 5 {
                    self.store::<4>(end, self.r[LR]);
                }
            }
            // REV, REV16 and REVSH
            10 => {
                self.r[d] = self.r[n].map(|word| match bits(code, 6, 2) {
                    0 => word.swap_bytes(),
                    1 => word.swap_bytes().rotate_left(16),
                    _ => signed((word as u16).swap_bytes() as u32, 16),
                });
            }
            // POP
            kind @ (12 | 13) => {
                self.r[SP] = self.load_many(self.r[SP], list);
                if kind == 13 {
                    let target = self.load::<4>(self.r[SP]);
                    self.r[SP] = self.r[SP].plus(4);
                    self.jump(target);
                }
            }
            // NOP and other hints
            15 => {}
            _ => panic!("unknown instruction at {:#x}", self.pc),
        }
    }

    /// Stores the registers in `list` from `address` on. Returns the end.
    fn store_many(&mut self, mut address: Word, list: u32) -> Word {
        for i in (0..8).filter(|i| bits(list, *i, 1) == 1) {
            self.store::<4>(address, self.r[i as usize]);
            address = address.plus(4);
        }
        address
    }

    fn load_many(&mut self, mut address: Word, list: u32) -> Word {
        for i in (0..8).filter(|i| bits(list, *i, 1) == 1) {
            self.r[i as usize] = self.load::<4>(address);
            address = address.plus(4);
        }
        address
    }

    /// Sets the flags that a result decides alone.
    fn result(&mut self, word: Word) -> Word {
        self.flags.negative = word.map(|word| word >> 31);
        self.flags.zero = word.equals(ZERO);
        self.flags.compared = None;
        word
    }

    fn add(&mut self, a: Word, b: Word, carry: Word) -> Word {
        let (sum, carry) = a.add(b, carry);
        self.flags.carry = carry;
        self.flags.overflow = ((a ^ sum) & (b ^ sum)).map(|word| word >> 31);
        self.result(sum)
    }

    fn subtract(&mut self, a: Word, b: Word) -> Word {
        let difference = self.add(a, !b, ONE);
        self.flags.compared = Some((a, b));
        difference
    }

    /// LSL, LSR, ASR or ROR. The carry is the last bit that falls out.
    fn shift(&mut self, kind: u32, word: Word, by: Word) -> Word {
        let count = by.value & 0xff;
        // The bits that fall out go to the other half of a 64-bit number
        let far = count.min(33);
        let shifted = |word: u32| match kind {
            0 => (word as u64) << far,
            1 => ((word as u64) << 32 >> far).rotate_left(32),
            2 => (((word as u64) << 32) as i64 >> far).rotate_left(32) as u64,
            _ => word.rotate_right(count) as u64,
        };
        let carry = |wide: u64| match kind {
            0 => (wide >> 32) as u32 & 1,
            1 | 2 => (wide >> 63) as u32,
            _ => (wide >> 31) as u32,
        };
        let mut result = word.map(|word| shifted(word) as u32);
        // Without a shift, the carry stays
        if count > 0 {
            self.flags.carry = word.map(|word| carry(shifted(word)));
        }
        if by.secret & 0xff != 0 {
            result.secret = u32::MAX;
            self.flags.carry.secret = 1;
        }
        self.result(result)
    }

    /// Whether a condition holds. The odd ones are the opposite of the one before.
    fn holds(&self, condition: u32) -> Word {
        let flags = &self.flags;
        let less = flags.negative ^ flags.overflow;
        let holds = match (condition >> 1, flags.compared) {
            // Equal, not below, above, not less and greater
            (0, Some((a, b))) => a.equals(b),
            (1, Some((a, b))) => a.is_below(b) ^ ONE,
            (4, Some((a, b))) => b.is_below(a),
            (5, Some((a, b))) => a.is_less(b) ^ ONE,
            (6, Some((a, b))) => b.is_less(a),
            (0, _) => flags.zero,
            (1, _) => flags.carry,
            (2, _) => flags.negative,
            (3, _) => flags.overflow,
            (4, _) => flags.carry & (flags.zero ^ ONE),
            (5, _) => less ^ ONE,
            _ => (flags.zero | less) ^ ONE,
        };
        holds ^ Word::public(condition & 1)
    }
}
