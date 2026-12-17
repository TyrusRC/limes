//! Shell-free fake scanner used by the supervisor tests. Behaviour is chosen by the first argument.

use std::process::Command;
use std::time::Duration;
use std::{env, fs, thread};

const SLEEP_FOREVER: Duration = Duration::from_secs(120);

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("exit") => std::process::exit(args[1].parse().unwrap()),
        Some("print") => args[1..].iter().for_each(|text| println!("{text}")),
        Some("print-err") => args[1..].iter().for_each(|text| eprintln!("{text}")),
        Some("print-env") => {
            let mut vars: Vec<String> = env::vars()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            vars.sort();
            vars.iter().for_each(|var| println!("{var}"));
        }
        Some("print-cwd") => println!("{}", env::current_dir().unwrap().display()),
        Some("print-file") => print!(
            "{}",
            fs::read_to_string(args[1].trim_start_matches('@')).unwrap()
        ),
        Some("flood") => {
            let (count, text): (usize, &str) = (args[1].parse().unwrap(), &args[2]);
            (0..count).for_each(|_| println!("{text}"));
        }
        Some("sleep") => thread::sleep(SLEEP_FOREVER),
        Some("spawn-sleeper") => {
            // The grandchild is meant to outlive this process unless the supervisor kills the group.
            #[allow(clippy::zombie_processes)]
            let sleeper = Command::new(env::current_exe().unwrap())
                .arg("sleep")
                .spawn()
                .unwrap();
            fs::write(&args[1], sleeper.id().to_string()).unwrap();
            println!("ready");
            thread::sleep(SLEEP_FOREVER);
        }
        other => panic!("unknown fake tool mode {other:?}"),
    }
}
