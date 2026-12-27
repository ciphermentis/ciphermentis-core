//! Starts the tests of every parameter set and judges what they report.

mod allowed;
mod report;
mod simulator;
pub mod valgrind;

use std::env;
use std::process::ExitCode;
use std::thread;

use crate::{SETS, planted_leak};
use report::Run;

/// Checks the code for this computer or, with the paths of chip programs, the
/// code for those chips. With the name of a parameter set, only runs its tests.
pub fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if let Some((_, run)) = SETS.iter().find(|(set, _)| arguments == [*set]) {
        planted_leak();
        run();
        return ExitCode::SUCCESS;
    }

    // Every set has its own run, all at the same time
    let runs: Vec<Run> = thread::scope(|scope| {
        let mut threads = Vec::new();
        for (set, _) in SETS {
            if arguments.is_empty() {
                threads.push(scope.spawn(move || valgrind::run(set)));
            }
            for path in &arguments {
                threads.push(scope.spawn(move || simulator::run(path, set)));
            }
        }
        threads.into_iter().map(|run| run.join().unwrap()).collect()
    });
    let mut clean = true;
    for run in runs {
        let problems = run.problems();
        let result = if problems.is_empty() { "ok" } else { "FAILED" };
        println!("{} on {}: {result}", run.set, run.processor);
        for problem in &problems {
            println!("  {problem}");
            clean = false;
        }
    }
    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
