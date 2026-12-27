//! Numbers that know which of their bits depend on a secret.

use std::ops::{BitAnd, BitOr, BitXor, Not};

/// The number in a register. A bit that is set in `secret` could be different
/// if the secrets were different.
#[derive(Clone, Copy)]
pub struct Word {
    pub value: u32,
    pub secret: u32,
}

pub const ZERO: Word = Word::public(0);
pub const ONE: Word = Word::public(1);

impl Word {
    pub const fn public(value: u32) -> Word {
        Word { value, secret: 0 }
    }

    /// 1 for yes, 0 for no.
    pub fn flag(value: bool, secret: bool) -> Word {
        Word {
            value: value as u32,
            secret: secret as u32,
        }
    }

    /// The smallest and the largest number that other secrets could give.
    fn range(self) -> (u32, u32) {
        (self.value & !self.secret, self.value | self.secret)
    }

    /// Moves the bits without mixing them.
    pub fn map(self, f: impl Fn(u32) -> u32) -> Word {
        Word {
            value: f(self.value),
            secret: f(self.secret),
        }
    }

    /// Adds the numbers and a carry. Returns the sum and the carry out of it.
    pub fn add(self, other: Word, carry: Word) -> (Word, Word) {
        let sum = |a: u32, b: u32, c: u32| a as u64 + b as u64 + c as u64;
        let value = sum(self.value, other.value, carry.value);
        // A carry is certain if the smallest and the largest numbers have it
        let ((a, a_most), (b, b_most)) = (self.range(), other.range());
        let (c, c_most) = carry.range();
        let secret = sum(a, b, c) ^ sum(a_most, b_most, c_most);
        let sum = Word {
            value: value as u32,
            secret: self.secret | other.secret | secret as u32,
        };
        let carry = Word {
            value: (value >> 32) as u32,
            secret: (secret >> 32) as u32,
        };
        (sum, carry)
    }

    pub fn plus(self, number: u32) -> Word {
        self.add(Word::public(number), ZERO).0
    }

    pub fn times(self, other: Word) -> Word {
        // A bit has no influence on the ones below it
        let secret = self.secret | other.secret;
        Word {
            value: self.value.wrapping_mul(other.value),
            secret: secret | secret.wrapping_neg(),
        }
    }

    pub fn equals(self, other: Word) -> Word {
        // One public bit that differs is enough to know
        let secret = self.secret | other.secret;
        let differs = (self.value ^ other.value) & !secret != 0;
        Word::flag(self.value == other.value, secret != 0 && !differs)
    }

    /// Whether this number is smaller, both without a sign.
    pub fn is_below(self, other: Word) -> Word {
        let ((a, a_most), (b, b_most)) = (self.range(), other.range());
        Word::flag(self.value < other.value, a < b_most && a_most >= b)
    }

    /// Whether this number is smaller, both with a sign.
    pub fn is_less(self, other: Word) -> Word {
        let flip = Word::public(1 << 31);
        (self ^ flip).is_below(other ^ flip)
    }
}

impl BitAnd for Word {
    type Output = Word;

    fn bitand(self, other: Word) -> Word {
        // A public 0 gives 0, whatever the other bit is
        let ((_, a_most), (_, b_most)) = (self.range(), other.range());
        Word {
            value: self.value & other.value,
            secret: (self.secret | other.secret) & a_most & b_most,
        }
    }
}

impl BitOr for Word {
    type Output = Word;

    fn bitor(self, other: Word) -> Word {
        !(!self & !other)
    }
}

impl BitXor for Word {
    type Output = Word;

    fn bitxor(self, other: Word) -> Word {
        Word {
            value: self.value ^ other.value,
            secret: self.secret | other.secret,
        }
    }
}

impl Not for Word {
    type Output = Word;

    fn not(self) -> Word {
        Word {
            value: !self.value,
            secret: self.secret,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tries every pair of 4-bit numbers with every choice of secret bits, at
    /// both ends of a word. The marks must be the bits that really change with
    /// the secrets.
    fn compare(operation: fn(Word, Word) -> Word) {
        for shift in [0, 28] {
            for marks in 0..=255u32 {
                let (a_secret, b_secret) = (marks >> 4 << shift, (marks & 15) << shift);
                for public in 0..=255u32 {
                    let a = (public >> 4 << shift) & !a_secret;
                    let b = ((public & 15) << shift) & !b_secret;
                    let run = |change: u32| {
                        let (x, y) = (change >> 4 << shift, (change & 15) << shift);
                        let word = |value, secret| Word { value, secret };
                        operation(
                            word(a | x & a_secret, a_secret),
                            word(b | y & b_secret, b_secret),
                        )
                    };
                    let first = run(0);
                    let changed =
                        (0..=255).fold(0, |all, change| all | first.value ^ run(change).value);
                    assert_eq!(
                        first.secret, changed,
                        "{a:#x} {a_secret:#x} {b:#x} {b_secret:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn marks_are_exact() {
        compare(|a, b| a & b);
        compare(|a, b| a | b);
        compare(|a, b| a ^ b);
        compare(|a, b| a.add(b, ZERO).0);
        compare(|a, b| a.add(b, ZERO).1);
        compare(|a, b| a.add(!b, ONE).0);
        compare(|a, b| a.add(!b, ONE).1);
        compare(Word::equals);
        compare(Word::is_below);
        compare(Word::is_less);
    }
}
