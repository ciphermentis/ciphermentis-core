//! SHAKE256, checked against NIST's `.rsp` files in `tests/data/`.

use crate::sha3::sponge::Sponge;
use crate::tests::rsp::read_cases;

// NIST's test files
const SHAKE256: &str = include_str!("../data/SHAKE256ShortMsg.rsp");
const SHAKE256_VARIABLE_OUTPUT: &str = include_str!("../data/SHAKE256VariableOut.rsp");

/// Checks every case in `file`, in one piece and in pieces.
fn check_file(file: &str, expected_case_count: usize) {
    let cases = read_cases(file);
    assert_eq!(cases.len(), expected_case_count, "number of cases");

    for (number, case) in cases.iter().enumerate() {
        // In one piece
        let mut sponge = Sponge::shake256();
        sponge.absorb(&case.message);
        let mut output = std::vec![0u8; case.output.len()];
        sponge.squeeze(&mut output);
        assert_eq!(output, case.output, "case {number}, in one piece");

        // Input, then output, in pieces of 1, 2, 3, … bytes
        let mut sponge = Sponge::shake256();
        let mut start = 0;
        let mut piece = 1;
        while start < case.message.len() {
            let end = usize::min(start + piece, case.message.len());
            sponge.absorb(&case.message[start..end]);
            start = end;
            piece += 1;
        }
        let mut output = std::vec![0u8; case.output.len()];
        let mut start = 0;
        let mut piece = 1;
        while start < output.len() {
            let end = usize::min(start + piece, output.len());
            sponge.squeeze(&mut output[start..end]);
            start = end;
            piece += 1;
        }
        assert_eq!(output, case.output, "case {number}, in pieces");
    }
}

#[test]
fn shake256() {
    check_file(SHAKE256, 273);
}

#[test]
fn shake256_variable_output() {
    check_file(SHAKE256_VARIABLE_OUTPUT, 1246);
}
