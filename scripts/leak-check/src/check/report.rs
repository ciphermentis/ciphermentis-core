//! Compares the reports with the allowed places.

use std::fs;

use super::allowed::ALLOWED;

/// The folder with the four crates.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// What the tests of one parameter set left behind.
pub struct Run {
    pub set: &'static str,
    pub processor: &'static str,
    pub passed: bool,
    /// What the tests printed, such as a failed assertion.
    pub printed: String,
    /// Each jump or address that depends on a secret, as the function calls
    /// that led there. The innermost comes first, and each one ends with its
    /// source line, such as `/repository/crates/cm-mldsa/src/math/sample.rs:98`.
    pub reports: Vec<Vec<String>>,
}

impl Run {
    /// Each place that is not allowed, and whatever else makes the run useless.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let mut saw_planted_leak = false;
        for calls in &self.reports {
            if calls.iter().any(|call| call.contains("planted_leak")) {
                saw_planted_leak = true;
                continue;
            }
            let problem = match Place::find(calls) {
                Some(place) if place.is_allowed() => continue,
                Some(place) => place.describe(),
                None if is_in_tests(calls) => continue,
                None => format!("outside the crates: {}", calls[0]),
            };
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
        if !saw_planted_leak {
            problems.push("the planted leak was missed".to_string());
        }
        if !self.passed {
            problems.push("the run failed".to_string());
            problems.extend(self.printed.lines().map(String::from));
        }
        problems
    }
}

/// Whether the test program itself jumped. It may, because it only knows what
/// the crates tell every caller, such as whether a key passed its checks.
fn is_in_tests(calls: &[String]) -> bool {
    // Rust's own library can be built into it
    let call = calls.iter().find(|call| !call.contains("/library/"));
    call.is_some_and(|call| call.contains("/scripts/leak-check/src/"))
}

/// The source line that a report is about.
struct Place {
    file: String,
    line: usize,
    function: String,
    text: String,
}

impl Place {
    /// The innermost line in the four crates.
    fn find(calls: &[String]) -> Option<Place> {
        for call in calls {
            let Some((_, place)) = call.rsplit_once("/crates/") else {
                continue;
            };
            // A bracket or a remark can follow
            let place = place.split([')', ' ']).next().unwrap();
            let Some((file, line)) = place.rsplit_once(':') else {
                continue;
            };
            // Rust's own library has a folder of this name too
            let Ok(source) = fs::read_to_string(format!("{CRATES}/{file}")) else {
                continue;
            };
            // Without a line number the text stays empty, which is not allowed
            let line = line.parse().unwrap_or(0);
            let before: Vec<&str> = source.lines().take(line).collect();
            let text = before.last().map_or("", |text| text.trim());
            // A derived == has no line of its own. Its caller counts
            if text.starts_with("#[derive(") || text.starts_with("pub struct ") {
                continue;
            }
            // The function is the last one that starts above the line
            let function = before
                .iter()
                .rev()
                .filter(|text| !text.trim_start().starts_with("//"))
                .find_map(|text| text.split_once("fn "))
                .map_or("", |(_, rest)| rest.split(['(', '<']).next().unwrap());
            // The simulator writes this where a jump has no line itself
            let after = if call.starts_with("after ") {
                "after "
            } else {
                ""
            };
            return Some(Place {
                file: file.to_string(),
                line,
                function: function.to_string(),
                text: format!("{after}{text}"),
            });
        }
        None
    }

    fn is_allowed(&self) -> bool {
        let crate_name = self.file.split('/').next().unwrap();
        let function = format!("{crate_name} {}", self.function);
        let line = self.text.trim_start_matches("after ");
        ALLOWED
            .iter()
            .any(|(name, allowed)| *name == function && ["", line, &self.text].contains(allowed))
    }

    fn describe(&self) -> String {
        format!(
            "crates/{}:{} in {}: {}",
            self.file, self.line, self.function, self.text
        )
    }
}
