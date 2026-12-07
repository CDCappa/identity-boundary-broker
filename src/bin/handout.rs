//! The hand-out client, in one of two modes, each for one kind of `kind = handout` conf:
//!
//! - `handout --name <name> -- <program> [<arg>...]` asks for a conf with an `env =` line and starts ONE program with
//!   the value in that variable of the program's environment. It never prints the value and never writes it to a file.
//! - `handout --name <name> --stdout` asks for a conf with a `service =` line, which the broker serves only to that
//!   service's virtual account, and writes the value once to its own standard output, for the service that started it
//!   and reads that output into memory. It starts no program, and it refuses when its standard output is a console.
//!
//! Before it sends anything it checks that the pipe is owned by the broker's service account: a process that created
//! the pipe's name while the broker was stopped would otherwise learn which value is wanted and could hand the caller a
//! value of its choice. The variable's name, or the stdout mark, comes from the broker's signed conf, never from this
//! command line, and each mode refuses the other kind of row. In program mode the exit code is the program's own; in
//! stdout mode 0 means the value and nothing else was written. In both, 2 means this client or the broker refused,
//! and neither a program was started nor anything written to standard output. A reason goes to standard error and
//! never holds the value.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::process::{Command, ExitCode};

use identity_boundary_broker::client::open_owned;
use identity_boundary_broker::handout::{exchange, Answer, Delivery, STDOUT_REPORTED};
use identity_boundary_broker::{handout_pipe_path, is_valid_backend, NAME};

fn refuse(why: &str) -> ExitCode {
    eprintln!("{NAME} handout: {why}");
    ExitCode::from(2)
}

const USAGE: &str = "usage: handout --name <name> -- <program> [<arg>...]  |  handout --name <name> --stdout";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (name, program, rest) = match args.as_slice() {
        [flag, name, stdout] if flag == "--name" && stdout == "--stdout" => {
            let Some(name) = name.to_str().filter(|n| is_valid_backend(n)) else {
                return refuse("the name is lowercase letters, digits and dashes");
            };
            return to_stdout(name);
        }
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
        Ok(Answer::Served { to: Delivery::Variable(env), value }) => (env, value),
        Ok(Answer::Served { to: Delivery::Stdout, mut value }) => {
            value.fill(0);
            return refuse(&format!("{name} is a row for a service's standard output, read with --stdout. The program was not started."));
        }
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

/// Stdout mode: the value of service row `name`, written once to standard output.
fn to_stdout(name: &str) -> ExitCode {
    // The value is for a reading process, never for a screen; a console here means the client was started by hand.
    let mut out = std::io::stdout().lock();
    if out.is_terminal() {
        return refuse("standard output is a console; --stdout writes only to a pipe or a file its caller opened");
    }
    let pipe = match open_owned(&handout_pipe_path(name)) {
        Ok(p) => p,
        Err(e) => return refuse(&e),
    };
    let mut value = match exchange(&pipe, STDOUT_REPORTED) {
        Ok(Answer::Served { to: Delivery::Stdout, value }) => value,
        Ok(Answer::Served { to: Delivery::Variable(_), mut value }) => {
            value.fill(0);
            return refuse(&format!("{name} is a row for a program's variable; it is never written to standard output"));
        }
        Ok(Answer::Refused(why)) => return refuse(&format!("the broker refused {name}: {why}")),
        Err(e) => return refuse(&e),
    };
    drop(pipe);
    let written = out.write_all(&value).and_then(|()| out.flush());
    value.fill(0);
    match written {
        Ok(()) => ExitCode::SUCCESS,
        // Part of the value may have reached the reader; the exit code tells it to discard what it read.
        Err(e) => refuse(&format!("writing to standard output failed ({e})")),
    }
}
