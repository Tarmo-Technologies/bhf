// SPDX-License-Identifier: Apache-2.0

//! Every `bhf` command line in the guides names a command that exists, with
//! options that command has.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn markdown_in(dir: &Path, pages: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "superpowers") {
                markdown_in(&path, pages);
            }
        } else if path.extension().is_some_and(|extension| extension == "md") {
            pages.push(path);
        }
    }
}

fn guides() -> Vec<PathBuf> {
    let root = repo_root();
    let mut pages = vec![
        root.join("README.md"),
        root.join("INSTALL.md"),
        root.join("CONTRIBUTING.md"),
    ];
    markdown_in(&root.join("docs"), &mut pages);
    pages.sort();
    pages
}

/// The command lines of a page's shell blocks, continued lines joined.
fn shell_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut shell = false;
    let mut open = false;
    let mut pending = String::new();
    for line in text.lines() {
        if let Some(language) = line.trim_start().strip_prefix("```") {
            open = !open;
            shell = open && matches!(language.trim(), "sh" | "bash" | "powershell");
            continue;
        }
        if !shell || line.trim_start().starts_with('#') {
            continue;
        }
        let line = line.trim_end();
        if let Some(start) = line.strip_suffix('\\').or_else(|| line.strip_suffix('`')) {
            pending.push_str(start);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        lines.push(std::mem::take(&mut pending));
    }
    lines
}

/// The words of a command line, and `;` in place of anything that ends a
/// command. A quoted part is one word with a leading quote, so it is not taken
/// for an option.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                if word.is_empty() {
                    word.push('"');
                }
            }
            (None, c) if c.is_whitespace() || "|;&()".contains(c) => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                if !c.is_whitespace() {
                    words.push(";".to_owned());
                }
            }
            (None, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

fn help(command: &[String], known: &mut BTreeMap<Vec<String>, String>) -> String {
    known
        .entry(command.to_vec())
        .or_insert_with(|| {
            let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
                .args(command)
                .arg("--help")
                .output()
                .expect("run bhf --help");
            String::from_utf8_lossy(&output.stdout).into_owned()
        })
        .clone()
}

/// The names in the `Commands:` list of a help text.
fn subcommands(help: &str) -> Vec<&str> {
    help.split("\nCommands:\n")
        .nth(1)
        .map(|rest| {
            rest.lines()
                .take_while(|line| !line.ends_with(':'))
                .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
                .filter_map(|line| line.split_whitespace().next())
                .collect()
        })
        .unwrap_or_default()
}

fn has_option(help: &str, option: &str) -> bool {
    help.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|word| word == option)
}

#[test]
fn every_command_in_the_guides_exists_with_its_options() {
    let mut known = BTreeMap::new();
    let mut wrong = Vec::new();
    let mut checked = 0usize;
    for page in guides() {
        let text = std::fs::read_to_string(&page).unwrap();
        let name = page
            .strip_prefix(repo_root())
            .unwrap()
            .display()
            .to_string();
        for line in shell_lines(&text) {
            let words = words(&line);
            let mut at = 0;
            while at < words.len() {
                let program = words[at].rsplit(['/', '\\']).next().unwrap_or_default();
                at += 1;
                // `bhf:local` is the container image, whose arguments are bhf's.
                if !matches!(program, "bhf" | "bhf.exe" | "bhf:local" | "bhf:small") {
                    continue;
                }
                let mut command: Vec<String> = Vec::new();
                let mut help_text = help(&command, &mut known);
                while let Some(word) = words.get(at) {
                    if !subcommands(&help_text).contains(&word.as_str()) {
                        break;
                    }
                    command.push(word.clone());
                    help_text = help(&command, &mut known);
                    at += 1;
                }
                let given = words[at..]
                    .iter()
                    .take_while(|word| !matches!(word.as_str(), ";" | "--" | ">"));
                let given: Vec<&String> = given.collect();
                if command.is_empty() {
                    // `docker build -t bhf:local .`, `cd bhf`, `bash` in the image.
                    continue;
                }
                checked += 1;
                for option in given {
                    let option = option.split('=').next().unwrap_or_default();
                    if option.starts_with("--") && !has_option(&help_text, option) {
                        wrong.push(format!("{name}: bhf {} {option}", command.join(" ")));
                    }
                }
            }
        }
    }
    assert!(checked > 150, "only {checked} commands were found");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_wrong_option_and_a_quoted_one_are_told_apart() {
    let lines =
        shell_lines("```sh\nbhf auto src \\\n  --jobs 1 --no-such=2\n```\n```json\nbhf x\n```\n");
    assert_eq!(lines, ["bhf auto src    --jobs 1 --no-such=2"]);
    assert_eq!(
        words("bhf auto --build-command \"make --jobs\" && ls"),
        [
            "bhf",
            "auto",
            "--build-command",
            "\"make --jobs",
            ";",
            ";",
            "ls"
        ]
    );
    let help =
        "\nCommands:\n  auto  Fuzz\n          more\n  list  List\n\nOptions:\n  -j, --jobs <N>\n";
    assert_eq!(subcommands(help), ["auto", "list"]);
    assert!(has_option(help, "--jobs"));
    assert!(!has_option(help, "--job"));
}
