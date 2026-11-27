//! The hand-out client: asks the broker for the one value a `kind = handout` conf names and starts ONE program with it
//! in one variable of that program's environment. It never prints the value and never writes it to a file.
//!
//! Usage: `handout --name <name> -- <program> [<arg>...]`
//!
//! Before it sends anything it checks that the pipe is owned by the broker's service account: a process that created
//! the pipe's name first would otherwise learn which value is wanted and could hand the program a value of its choice.
//! The variable's name comes from the broker's signed conf, never from this command line. The exit code is the
//! program's own; 2 means this client refused or the broker did, and the program was not started.

use std::ffi::OsString;
use std::process::{Command, ExitCode};

use identity_boundary_broker::client::open_owned;
use identity_boundary_broker::handout::{exchange, Answer};
use identity_boundary_broker::{handout_pipe_path, is_valid_backend, NAME};

fn refuse(why: &str) -> ExitCode {
    eprintln!("{NAME} handout: {why}");
    ExitCode::from(2)
}

const USAGE: &str = "usage: handout --name <name> -- <program> [<arg>...]";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (name, program, rest) = match args.as_slice() {
        [flag, name, dashes, program, rest @ ..] if flag == "--name" && dashes == "--" => (name, program, rest),
        _ => return refuse(USAGE),
    };
    let Some(name) = name.to_str().filter(|n| is_valid_backend(n)) else {
        return refuse("the name is lowercase letters, digits and dashes");
    };
    let Some(reported) = program.to_str() else {
        return refuse("the program's path is not Unicode text, so it cannot be reported to the broker");
    };

    let pipe = match open_owned(&handout_pipe_path(name)) {
        Ok(p) => p,
        Err(e) => return refuse(&e),
    };
    let (env, value) = match exchange(&pipe, reported) {
        Ok(Answer::Served { env, value }) => (env, value),
        Ok(Answer::Refused(why)) => return refuse(&format!("the broker refused {name}: {why}. The program was not started.")),
        Err(e) => return refuse(&format!("{e}. The program was not started.")),
    };
    drop(pipe);
    let text = match String::from_utf8(value) {
        Ok(t) => t,
        Err(e) => {
            e.into_bytes().fill(0);
            return refuse("the value is not UTF-8 text. The program was not started.");
        }
    };
    let mut command = Command::new(program);
    command.args(rest).env(&env, &text);
    // `Command` keeps its own copy of the environment until it is dropped; this buffer is zeroed here. Any process of
    // the user can read the started program's environment anyway, so the copy adds no reach.
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    drop(bytes);
    let spawned = command.spawn();
    drop(command);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return refuse(&format!("cannot start {reported} ({e})")),
    };
    match child.wait() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(e) => refuse(&format!("waiting for {reported} failed ({e})")),
    }
}
