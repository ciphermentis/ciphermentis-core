//! A small JSON reader for NIST's test files.

// Spelled out because the unit tests in tests/unit/ also use this file, without the std prelude
use std::string::String;
use std::vec::Vec;

/// One JSON value.
#[derive(Clone)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>), // name–value pairs
}

impl Json {
    /// Reads a whole JSON document.
    pub fn parse(text: &str) -> Json {
        let bytes = text.as_bytes();
        let mut position = 0;
        let value = parse_value(bytes, &mut position);
        skip_whitespace(bytes, &mut position);
        assert_eq!(
            position,
            bytes.len(),
            "unexpected text after the JSON value"
        );
        value
    }

    /// The value under `name` in this object.
    pub fn get(&self, name: &str) -> &Json {
        match self {
            Json::Object(entries) => {
                for entry in entries {
                    if entry.0 == name {
                        return &entry.1;
                    }
                }
                panic!("no {name:?} in this object")
            }
            _ => panic!("looking for {name:?} in something that is not an object"),
        }
    }

    /// Whether this object has a value under `name`.
    pub fn has(&self, name: &str) -> bool {
        match self {
            Json::Object(entries) => {
                for entry in entries {
                    if entry.0 == name {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// This string's text.
    pub fn text(&self) -> &str {
        match self {
            Json::Text(text) => text,
            _ => panic!("not a string"),
        }
    }

    /// This array's items.
    pub fn items(&self) -> &[Json] {
        match self {
            Json::Array(items) => items,
            _ => panic!("not an array"),
        }
    }

    /// This boolean's value.
    pub fn boolean(&self) -> bool {
        match self {
            Json::Bool(value) => *value,
            _ => panic!("not a boolean"),
        }
    }

    /// This number's value.
    pub fn number(&self) -> f64 {
        match self {
            Json::Number(value) => *value,
            _ => panic!("not a number"),
        }
    }
}

/// Moves past spaces and newlines.
fn skip_whitespace(bytes: &[u8], position: &mut usize) {
    while *position < bytes.len() && bytes[*position].is_ascii_whitespace() {
        *position += 1;
    }
}

/// Moves past `expected`, which must come next.
fn expect(bytes: &[u8], position: &mut usize, expected: &str) {
    skip_whitespace(bytes, position);
    assert!(
        bytes[*position..].starts_with(expected.as_bytes()),
        "expected {expected:?} at byte {position}"
    );
    *position += expected.len();
}

/// Reads any value.
fn parse_value(bytes: &[u8], position: &mut usize) -> Json {
    skip_whitespace(bytes, position);
    match bytes[*position] {
        b'{' => parse_object(bytes, position),
        b'[' => parse_array(bytes, position),
        b'"' => Json::Text(parse_string(bytes, position)),
        b't' => {
            expect(bytes, position, "true");
            Json::Bool(true)
        }
        b'f' => {
            expect(bytes, position, "false");
            Json::Bool(false)
        }
        b'n' => {
            expect(bytes, position, "null");
            Json::Null
        }
        _ => parse_number(bytes, position),
    }
}

/// Reads `{ "name": value, ... }`.
fn parse_object(bytes: &[u8], position: &mut usize) -> Json {
    expect(bytes, position, "{");
    let mut entries = Vec::new();
    skip_whitespace(bytes, position);
    if bytes[*position] == b'}' {
        *position += 1;
        return Json::Object(entries);
    }
    loop {
        skip_whitespace(bytes, position);
        let name = parse_string(bytes, position);
        expect(bytes, position, ":");
        let value = parse_value(bytes, position);
        entries.push((name, value));

        skip_whitespace(bytes, position);
        if bytes[*position] == b',' {
            *position += 1;
        } else {
            expect(bytes, position, "}");
            return Json::Object(entries);
        }
    }
}

/// Reads `[ value, ... ]`.
fn parse_array(bytes: &[u8], position: &mut usize) -> Json {
    expect(bytes, position, "[");
    let mut items = Vec::new();
    skip_whitespace(bytes, position);
    if bytes[*position] == b']' {
        *position += 1;
        return Json::Array(items);
    }
    loop {
        items.push(parse_value(bytes, position));

        skip_whitespace(bytes, position);
        if bytes[*position] == b',' {
            *position += 1;
        } else {
            expect(bytes, position, "]");
            return Json::Array(items);
        }
    }
}

/// Reads `"text"`.
fn parse_string(bytes: &[u8], position: &mut usize) -> String {
    expect(bytes, position, "\"");
    let mut text = Vec::new();
    loop {
        let byte = bytes[*position];
        *position += 1;
        match byte {
            b'"' => break,
            b'\\' => {
                let escaped = bytes[*position];
                *position += 1;
                match escaped {
                    b'"' | b'\\' | b'/' => text.push(escaped),
                    b'n' => text.push(b'\n'),
                    b't' => text.push(b'\t'),
                    b'r' => text.push(b'\r'),
                    _ => panic!("unsupported escape \\{}", escaped as char),
                }
            }
            _ => text.push(byte),
        }
    }
    String::from_utf8(text).unwrap()
}

/// Reads a number.
fn parse_number(bytes: &[u8], position: &mut usize) -> Json {
    let start = *position;
    while *position < bytes.len() && b"+-.0123456789eE".contains(&bytes[*position]) {
        *position += 1;
    }
    let digits = std::str::from_utf8(&bytes[start..*position]).unwrap();
    Json::Number(digits.parse().unwrap())
}
