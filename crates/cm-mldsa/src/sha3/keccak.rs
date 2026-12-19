//! The `Keccak-f[1600]` permutation inside SHA-3 (FIPS 202 §3).

use crate::secret::wipe::wipe_words;

/// Round constants (ι step).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation amounts (ρ step), in the order π visits the lanes.
const RHO_ROTATIONS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Lane visiting order (π step), starting from lane 1.
const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Scrambles the state with 24 rounds. Lane (x, y) is at index x + 5·y.
pub fn keccak_f1600(state: &mut [u64; 25]) {
    // Working values, wiped at the end
    let mut column_parity = [0u64; 5];
    let mut row = [0u64; 5];
    for round in 0..24 {
        // θ: mix in the parity of nearby columns
        for x in 0..5 {
            column_parity[x] =
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = column_parity[(x + 4) % 5] ^ column_parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }

        // ρ and π: rotate each lane and move it
        let mut carried = state[1];
        for i in 0..24 {
            let lane = PI_LANES[i];
            let next = state[lane];
            state[lane] = carried.rotate_left(RHO_ROTATIONS[i]);
            carried = next;
        }

        // χ: mix each row
        for y in 0..5 {
            for x in 0..5 {
                row[x] = state[x + 5 * y];
            }
            for x in 0..5 {
                state[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }

        // ι: add the round constant
        state[0] ^= ROUND_CONSTANTS[round];
    }

    wipe_words(&mut column_parity);
    wipe_words(&mut row);
}
