//! nightmail-bench: an open-loop HTTP load generator (`load`) and a counter of the messages a server sends to
//! Postgres (`pgcount`). See README.md.

mod load;
mod pgcount;

use std::process::ExitCode;
use std::str::FromStr;

const USAGE: &str = "usage: nightmail-bench load --url http://HOST:PORT (--path TARGET | --path-file FILE) [--keys-file FILE]
         [--method GET] [--body-file FILE] [--content-type TYPE] [--header 'name: value']...
         [--rate 50] [--seconds 60] [--warmup 10] [--connections 32] [--seq-token TOKEN]
       nightmail-bench pgcount --listen 127.0.0.1:PORT --to HOST:PORT";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next();
    let rest: Vec<String> = args.collect();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("nightmail-bench: {error}");
            return ExitCode::from(2);
        }
    };
    let result = match command.as_deref() {
        Some("load") => runtime.block_on(load::main(&rest)),
        Some("pgcount") => runtime.block_on(pgcount::main(&rest)),
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("nightmail-bench: {message}");
            ExitCode::from(2)
        }
    }
}

/// Command-line flags: every flag takes exactly one value; a flag may repeat.
pub struct Flags(Vec<(String, String)>);

impl Flags {
    pub fn parse(args: &[String], known: &[&str]) -> Result<Self, String> {
        let mut pairs = Vec::new();
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            let name = flag.strip_prefix("--").filter(|name| known.contains(name));
            let (Some(name), Some(value)) = (name, args.next()) else {
                return Err(format!("unknown flag or missing value: {flag}\n{USAGE}"));
            };
            pairs.push((name.to_string(), value.clone()));
        }
        Ok(Self(pairs))
    }

    /// The last value given for a flag.
    pub fn one(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn number<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.one(name) {
            None => Ok(default),
            Some(value) => value
                .parse()
                .map_err(|_| format!("--{name}: not a number: {value}")),
        }
    }
}
