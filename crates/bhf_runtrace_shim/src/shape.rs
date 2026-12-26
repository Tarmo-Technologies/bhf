// SPDX-License-Identifier: Apache-2.0

//! What bhf's oracles look at in the strings of an event.
//!
//! These are the predicates of `finding_rules::oracle_registry`, asked about
//! the bytes a hook has. A hook may not take memory from the heap, and bhf's
//! own do.

/// A number that two values of the field `key` have in common only if every
/// oracle says the same of both.
pub fn shape(key: &[u8], value: &[u8]) -> u64 {
    let (first, second) = match key {
        b"p" => (has_parent_directory(value), is_in_shared_directory(value)),
        b"l" => (is_unsafe_library(trim(value)), false),
        b"c" => (has_shell_syntax(trim(value)), false),
        b"f" => (has_conversion(value), false),
        // The name of a variable, or that of a host.
        b"n" => (is_secret(value), is_remote(trim(value))),
        b"a" => (is_remote(trim(value)), false),
        _ => (false, false),
    };
    u64::from(first) | u64::from(second) << 1
}

/// `value` without white space around it, as `str::trim` leaves the text that
/// is logged: there each byte is the character of the same number.
fn trim(value: &[u8]) -> &[u8] {
    let is_text = |byte: &u8| !char::from(*byte).is_whitespace();
    let first = value.iter().position(is_text);
    let last = value.iter().rposition(is_text);
    first.zip(last).map_or(&[], |(from, to)| &value[from..=to])
}

fn has_parent_directory(path: &[u8]) -> bool {
    path.split(|byte| matches!(byte, b'/' | b'\\'))
        .any(|part| part == b"..")
}

fn starts_with_any(path: &[u8], directories: &[&[u8]]) -> bool {
    directories.iter().any(|dir| path.starts_with(dir))
}

/// Whether every user may write to the directory.
fn is_in_shared_directory(path: &[u8]) -> bool {
    starts_with_any(path, &[b"/tmp/", b"/var/tmp/", b"/dev/shm/"])
}

/// Whether somebody else may have put the library there. A path of Windows
/// has no meaning here and counts as one.
fn is_unsafe_library(library: &[u8]) -> bool {
    const SYSTEM: [&[u8]; 5] = [
        b"/lib/",
        b"/lib64/",
        b"/usr/lib/",
        b"/usr/lib64/",
        b"/usr/local/lib/",
    ];
    let from_the_system = starts_with_any(library, &SYSTEM) && !has_parent_directory(library);
    !library.is_empty() && !from_the_system
}

fn has_shell_syntax(command: &[u8]) -> bool {
    command.iter().enumerate().any(|(at, byte)| match byte {
        b';' | b'|' | b'`' | b'\n' | b'<' | b'>' => true,
        b'&' => command.get(at + 1) == Some(&b'&'),
        b'$' => command.get(at + 1) == Some(&b'('),
        _ => false,
    })
}

fn has_conversion(format: &[u8]) -> bool {
    let mut rest = format.iter();
    while rest.any(|byte| *byte == b'%') {
        if rest.next() != Some(&b'%') {
            return true;
        }
    }
    false
}

/// Whether the name of a variable tells of a secret, in whatever case and with
/// whatever between the letters.
fn is_secret(name: &[u8]) -> bool {
    const WORDS: [(&[u8], u32); 8] = [
        with_letters(b"SECRET"),
        with_letters(b"PASSWORD"),
        with_letters(b"PASSWD"),
        with_letters(b"TOKEN"),
        with_letters(b"CREDENTIAL"),
        with_letters(b"APIKEY"),
        with_letters(b"ACCESSKEY"),
        with_letters(b"PRIVATEKEY"),
    ];
    let (_, letters) = with_letters(name);
    // Few names have all the letters of a word, in whatever order.
    let is_possible = |of_word: u32| of_word & !letters == 0;
    WORDS
        .iter()
        .any(|(word, of_word)| is_possible(*of_word) && spells(name, word))
}

/// `text`, and a bit for each letter in it, which other bytes share.
const fn with_letters(text: &[u8]) -> (&[u8], u32) {
    let (mut letters, mut at) = (0, 0);
    while at < text.len() {
        letters |= 1 << (text[at] & 31);
        at += 1;
    }
    (text, letters)
}

/// Whether the letters and digits of `name` hold `word`.
fn spells(name: &[u8], word: &[u8]) -> bool {
    (0..name.len()).any(|from| {
        let letters = name[from..].iter().filter(|b| b.is_ascii_alphanumeric());
        let letters = letters.map(u8::to_ascii_uppercase).take(word.len());
        letters.eq(word.iter().copied())
    })
}

/// Whether the address is one on the network and not a local socket's path.
fn is_remote(address: &[u8]) -> bool {
    address.first().is_some_and(|first| *first != b'/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use finding_rules::oracle_registry::ORACLE_REGISTRY;
    use finding_rules::oracle_sdk::OracleRuntimeEvent as Event;
    use std::collections::BTreeMap;

    /// The events bhf makes of the lines the shim logs, for each string field
    /// an oracle looks at.
    fn events(key: &str, value: &str) -> Vec<Event> {
        let api = || "api".to_owned();
        let value = || value.to_owned();
        match key {
            "p" => vec![
                Event::FilePath {
                    api: api(),
                    path: value(),
                },
                Event::FileDeletion {
                    api: api(),
                    path: value(),
                },
                Event::InsecureTempFile {
                    api: api(),
                    path: value(),
                },
                Event::InsecurePermissions {
                    api: api(),
                    path: value(),
                    mode: 0o777,
                },
                Event::Toctou {
                    api: api(),
                    path: value(),
                },
            ],
            "l" => vec![Event::Library {
                api: api(),
                library: value(),
            }],
            "c" => vec![Event::TaintedCommand {
                api: "system".to_owned(),
                command: value(),
                taint_offset: 0,
            }],
            "f" => vec![Event::FormatString {
                api: api(),
                format: value(),
                controlled: true,
            }],
            "n" => vec![
                Event::EnvVar {
                    api: api(),
                    name: value(),
                },
                Event::NetworkAddress {
                    api: api(),
                    address: value(),
                },
            ],
            "a" => vec![Event::NetworkAddress {
                api: api(),
                address: value(),
            }],
            _ => unreachable!(),
        }
    }

    fn rules(key: &str, value: &[u8]) -> Vec<String> {
        let logged: String = value.iter().map(|byte| char::from(*byte)).collect();
        let events = events(key, &logged);
        let hits = events.iter().flat_map(|event| {
            let hits = ORACLE_REGISTRY.iter();
            hits.filter_map(move |oracle| oracle.evaluate(event))
        });
        hits.map(|hit| hit.rule_id).collect()
    }

    /// Strings with and without all that an oracle asks for, and with what
    /// looks nearly like it.
    fn strings() -> Vec<Vec<u8>> {
        const STARTS: &[&[u8]] = &[
            b"",
            b" ",
            b"\t/",
            b"/",
            b"./",
            b"../",
            b"..\\",
            b"/tmp/",
            b" /tmp/",
            b"/tmp",
            b"/var/tmp/",
            b"/dev/shm/",
            b"/run/user/",
            b"/lib/",
            b"/lib64/",
            b"/usr/lib/",
            b"/usr/lib64/",
            b"/usr/local/lib/",
            b"/usr/share/",
            b"/libexec/",
        ];
        const MIDDLES: &[&[u8]] = &[
            b"",
            b"name",
            b"..",
            b"...",
            b"a..b",
            b"/../",
            b"a\\..\\b",
            b";",
            b"&",
            b"&&",
            b"a&b",
            b"|",
            b"||",
            b"`id`",
            b"$HOME",
            b"$(id)",
            b"$",
            b"\n",
            b"a\nb",
            b"<",
            b">",
            b"%",
            b"%%",
            b"%s",
            b"100%",
            b"%%%",
            b"a%%b%d",
            b"SECRET",
            b"my_secret",
            b"Pass-Word",
            b"passwd",
            b"PASS",
            b"apikey",
            b"API_KEY",
            b"ACCESS",
            b"access-key",
            b"private key",
            b"PRIVATE",
            b"token",
            b"TO",
            b"KEN",
            b"credential",
            b"credit",
        ];
        const ENDS: &[&[u8]] = &[
            b"",
            b" ",
            b"\n",
            b"\x0b",
            b"\x85\xa0",
            b"/..",
            b"x",
            b"\xe9",
        ];
        let starts = STARTS.iter();
        let two = starts.flat_map(|start| MIDDLES.iter().map(move |middle| [*start, middle]));
        let three = two.flat_map(|two| ENDS.iter().map(move |end| [two[0], two[1], end]));
        three.map(|parts| parts.concat()).collect()
    }

    /// An oracle that tells two strings apart which have the same shape would
    /// miss one that comes late, when many of the other have been logged.
    #[test]
    fn every_oracle_says_the_same_of_two_strings_of_one_shape() {
        for key in ["p", "l", "c", "f", "n", "a"] {
            let mut said = BTreeMap::new();
            // An empty command would differ, and no hook logs one.
            for value in strings().into_iter().filter(|value| !value.is_empty()) {
                let shape = shape(key.as_bytes(), &value);
                let rules = rules(key, &value);
                let (first, of_first) = said
                    .entry(shape)
                    .or_insert_with(|| (value.clone(), rules.clone()));
                assert_eq!(
                    *of_first,
                    rules,
                    "{key}: {:?} and {:?}",
                    first.escape_ascii().to_string(),
                    value.escape_ascii().to_string()
                );
            }
            assert!(said.len() > 1, "{key}: no two strings differ");
        }
    }

    /// What no oracle asks about makes no further class.
    #[test]
    fn strings_that_differ_in_nothing_else_have_one_shape() {
        let alike: [(&[u8], [&[u8]; 3]); 4] = [
            (b"p", [b"/etc/one.conf", b"two;%s", b"/usr/lib/a..b"]),
            (b"n", [b"HOME", b"API_VERSION", b"SECTION"]),
            (b"c", [b"ls -l", b"a & b", b"echo $HOME"]),
            (b"q", [b"SELECT 1", b"../;%s", b""]),
        ];
        for (key, values) in alike {
            let shapes = values.map(|value| shape(key, value));
            assert_eq!(shapes, [shapes[0]; 3], "{}", key.escape_ascii());
        }
    }
}
