//! What a program on a simulated chip can ask for. `chip.rs` sends these
//! numbers and `check/simulator` answers them.

/// Marks bytes as secret or as public.
pub const SECRET: u32 = 0;
pub const PUBLIC: u32 = 1;
/// Asks whether one of the bytes depends on a secret.
pub const IS_SECRET: u32 = 2;
/// Asks for the number of the parameter set to test.
pub const SET: u32 = 3;
pub const PRINT: u32 = 4;
/// End the run.
pub const PASSED: u32 = 5;
pub const FAILED: u32 = 6;
