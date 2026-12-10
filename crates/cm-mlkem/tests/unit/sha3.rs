//! SHA-3 and SHAKE, checked against NIST's `.rsp` files in `tests/data/`.

use std::vec::Vec;

use crate::sha3::sponge::Sponge;
use crate::tests::hex;

// NIST's test files
const SHA3_256: &str = include_str!("../data/SHA3_256ShortMsg.rsp");
const SHA3_512: &str = include_str!("../data/SHA3_512ShortMsg.rsp");
const SHAKE128: &str = include_str!("../data/SHAKE128ShortMsg.rsp");
const SHAKE256: &str = include_str!("../data/SHAKE256ShortMsg.rsp");
const SHAKE128_VARIABLE_OUTPUT: &str = include_str!("../data/SHAKE128VariableOut.rsp");
const SHAKE256_VARIABLE_OUTPUT: &str = include_str!("../data/SHAKE256VariableOut.rsp");

/// One test case.
struct Case {
    message: Vec<u8>,
    output: Vec<u8>,
}

/// Reads the test cases from a `.rsp` file (lines of `Name = value`).
fn read_cases(file: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut message = Vec::new();
    let mut message_bits = None;
    let mut output_bits = None;

    for line in file.lines() {
        match line.trim().split_once(" = ") {
            Some(("Len", value)) => message_bits = Some(value.parse::<usize>().unwrap()),
            Some(("Outputlen", value)) => output_bits = Some(value.parse::<usize>().unwrap()),
            Some(("Msg", value)) => message = hex(value),
            // The expected output ends a case
            Some(("MD", value)) | Some(("Output", value)) => {
                // The empty message is written "Msg = 00", so cut to `Len`
                if let Some(bits) = message_bits {
                    assert_eq!(bits % 8, 0, "only whole-byte messages are tested");
                    message.truncate(bits / 8);
                }
                let output = hex(value);
                if let Some(bits) = output_bits {
                    assert_eq!(output.len() * 8, bits);
                }
                cases.push(Case { message, output });
                message = Vec::new();
                message_bits = None;
                output_bits = None;
            }
            _ => {}
        }
    }
    cases
}

/// A new sponge for the named function.
fn new_sponge(function: &str) -> Sponge {
    match function {
        "SHA3-256" => Sponge::sha3_256(),
        "SHA3-512" => Sponge::sha3_512(),
        "SHAKE128" => Sponge::shake128(),
        "SHAKE256" => Sponge::shake256(),
        _ => panic!("unknown function {function}"),
    }
}

/// Checks every case in `file`, in one piece and in pieces.
fn check_file(file: &str, function: &str, expected_case_count: usize) {
    let cases = read_cases(file);
    assert_eq!(
        cases.len(),
        expected_case_count,
        "{function}: number of cases"
    );

    for number in 0..cases.len() {
        let case = &cases[number];

        // In one piece
        let mut sponge = new_sponge(function);
        sponge.absorb(&case.message);
        let mut output = std::vec![0u8; case.output.len()];
        sponge.squeeze(&mut output);
        assert_eq!(
            output, case.output,
            "{function} case {number}, in one piece"
        );

        // Input in pieces of 1, 2, 3, … bytes
        let mut sponge = new_sponge(function);
        let mut start = 0;
        let mut piece = 1;
        while start < case.message.len() {
            let end = usize::min(start + piece, case.message.len());
            sponge.absorb(&case.message[start..end]);
            start = end;
            piece += 1;
        }
        // Output in pieces of 1, 2, 3, … bytes
        let mut output = std::vec![0u8; case.output.len()];
        let mut start = 0;
        let mut piece = 1;
        while start < output.len() {
            let end = usize::min(start + piece, output.len());
            sponge.squeeze(&mut output[start..end]);
            start = end;
            piece += 1;
        }
        assert_eq!(output, case.output, "{function} case {number}, in pieces");
    }
}

#[test]
fn sha3_256() {
    check_file(SHA3_256, "SHA3-256", 137);
}

#[test]
fn sha3_512() {
    check_file(SHA3_512, "SHA3-512", 73);
}

#[test]
fn shake128() {
    check_file(SHAKE128, "SHAKE128", 337);
}

#[test]
fn shake256() {
    check_file(SHAKE256, "SHAKE256", 273);
}

#[test]
fn shake128_variable_output() {
    check_file(SHAKE128_VARIABLE_OUTPUT, "SHAKE128", 1126);
}

#[test]
fn shake256_variable_output() {
    check_file(SHAKE256_VARIABLE_OUTPUT, "SHAKE256", 1246);
}
