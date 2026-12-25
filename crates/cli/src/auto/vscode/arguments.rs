// SPDX-License-Identifier: Apache-2.0

//! Compiler command lines: the options of one that matter to a harness build,
//! and the files and libraries it names.

use std::collections::VecDeque;
use std::path::Path;

use harness_gen::build_safety::is_compile_flag_usable;

use super::tree::Tree;
use crate::auto::build_probe::decode_response_file;
use crate::auto::jsonc::read_bytes;
use crate::auto::msbuild_import::{resolve_path, slash_text};
use crate::generate_harness::{
    split_windows_command_line, tokenize_response_file, translate_msvc_compile_arguments,
};

/// How many response files one command line may read.
const MAX_RESPONSE_FILES: usize = 32;
/// The largest response file read.
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// What a compiler command line says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Arguments {
    /// The options that may shape how a source is compiled, in the spelling of
    /// GCC and clang.
    pub options: Vec<String>,
    /// The words that name files.
    pub files: Vec<String>,
    /// The libraries it links, as `name.lib`.
    pub libraries: Vec<String>,
    /// What could not be used: response files that are not in the tree, and
    /// options no Makefile can hold.
    pub left_out: Vec<String>,
}

/// Options with an operand that a harness build needs. An operand in the next
/// word is joined to these.
const JOINED: [&str; 3] = ["-D", "-U", "-I"];
/// The same, for options that keep their operand in the next word.
const PAIRED: [&str; 5] = ["-include", "-imacros", "-isystem", "-iquote", "-idirafter"];
/// Options with an operand in the next word that a harness build does without.
const SKIPPED: [&str; 19] = [
    "-o",
    "-x",
    "-L",
    "-MF",
    "-MT",
    "-MQ",
    "-MJ",
    "-T",
    "-u",
    "-z",
    "-e",
    "-Xlinker",
    "-Xassembler",
    "-Xpreprocessor",
    "-Xclang",
    "-framework",
    "-arch",
    "-target",
    "--param",
];
/// Stands for the root of the tree while the options of `cl` are read, which
/// may start with a slash as a path does.
const ROOT: &str = "\u{1}";

impl Arguments {
    /// Read the `words` that follow the name of a compiler started in
    /// `directory`, which `speaks_cl` when it is `cl` or `clang-cl`.
    pub(super) fn read(tree: &Tree, words: Vec<String>, directory: &Path, speaks_cl: bool) -> Self {
        let mut found = Self::default();
        let mut words = found.read_response_files(tree, words, directory, speaks_cl);
        if speaks_cl {
            let is_library = |word: &&String| {
                !word.starts_with(['/', '-']) && word.to_ascii_lowercase().ends_with(".lib")
            };
            found.libraries = words.iter().filter(is_library).cloned().collect();
            words = respelled(tree, &words, directory);
        }
        found.sort(words);
        found
    }

    /// `words` with each `@file` replaced by the words of the file.
    fn read_response_files(
        &mut self,
        tree: &Tree,
        words: Vec<String>,
        directory: &Path,
        speaks_cl: bool,
    ) -> Vec<String> {
        let mut left = MAX_RESPONSE_FILES;
        let mut queue = VecDeque::from(words);
        let mut out = Vec::new();
        while let Some(word) = queue.pop_front() {
            let Some(name) = word.strip_prefix('@') else {
                out.push(word);
                continue;
            };
            let path = resolve_path(directory, name);
            let is_read = left > 0 && tree.holds(&path);
            left = left.saturating_sub(1);
            match read_bytes(&path, MAX_RESPONSE_BYTES) {
                Ok(bytes) if is_read => {
                    let text = decode_response_file(&bytes);
                    let inner = if speaks_cl {
                        split_windows_command_line(&text)
                    } else {
                        tokenize_response_file(&text)
                    };
                    for word in inner.into_iter().rev() {
                        queue.push_front(word);
                    }
                }
                _ => self.left_out.push(word),
            }
        }
        out
    }

    /// Tell the options in `words`, in the GCC spelling, from the files.
    fn sort(&mut self, words: Vec<String>) {
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            let option = if JOINED.contains(&word.as_str()) {
                let Some(operand) = words.next() else { break };
                vec![word + &operand]
            } else if PAIRED.contains(&word.as_str()) {
                let Some(operand) = words.next() else { break };
                vec![word, operand.replace('\\', "/")]
            } else if SKIPPED.contains(&word.as_str()) {
                words.next();
                continue;
            } else if let Some(name) = word.strip_prefix("-l") {
                let name = match name {
                    "" => words.next(),
                    name => Some(name.to_owned()),
                };
                self.libraries.extend(name.map(|name| name + ".lib"));
                continue;
            } else if word.starts_with("-L") || word.starts_with("-Wl,") {
                continue;
            } else if word.starts_with('-') {
                vec![word]
            } else {
                self.files.push(word);
                continue;
            };
            let option = option
                .into_iter()
                .map(|word| match word.strip_prefix("-I") {
                    Some(dir) => format!("-I{}", dir.replace('\\', "/")),
                    None => word,
                });
            let option: Vec<String> = option.collect();
            if option.iter().all(|word| is_compile_flag_usable(word)) {
                self.options.extend(option);
            } else {
                self.left_out.push(option.join(" "));
            }
        }
    }
}

/// The words of a `cl` command line in the spelling of GCC.
fn respelled(tree: &Tree, words: &[String], directory: &Path) -> Vec<String> {
    let root = slash_text(tree.root());
    let compiler = std::iter::once("cl".to_owned());
    let words = words
        .iter()
        .map(|word| match word.replace('\\', "/").strip_prefix(&root) {
            Some(rest) if rest.starts_with('/') => format!("{ROOT}{rest}"),
            _ => word.clone(),
        });
    let words: Vec<String> = compiler.chain(words).collect();
    let (words, _) = translate_msvc_compile_arguments(&words, directory);
    let words = words.into_iter().skip(1);
    words.map(|word| word.replace(ROOT, &root)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;

    fn read(root: &Path, speaks_cl: bool, words: &[&str]) -> Arguments {
        let tree = Tree::new(root, Path::new("/nowhere"));
        let words = words.iter().map(|word| (*word).to_owned()).collect();
        Arguments::read(&tree, words, tree.root(), speaks_cl)
    }

    #[test]
    fn options_are_told_from_files_and_libraries() {
        let temp = tempfile::tempdir().unwrap();
        let found = read(
            temp.path(),
            false,
            &[
                "-c",
                "-Wall",
                "-D",
                "A=1",
                "-DB",
                "-I",
                r"inc\sub",
                "-Ilib",
                "-isystem",
                "sys",
                "-include",
                "pre.h",
                "a.c",
                "-o",
                "b.c",
                "-MF",
                "c.c",
                "-lz",
                "-l",
                "m",
                "-Ldir",
                "-Wl,-rpath,$ORIGIN",
                "-x",
                "c",
                "libd.a",
                "-DC=$(id)",
                "-include",
                "e#.h",
                "-std=c11",
                "-D",
            ],
        );
        assert_eq!(
            found.options.join(" "),
            "-c -Wall -DA=1 -DB -Iinc/sub -Ilib -isystem sys -include pre.h -std=c11"
        );
        assert_eq!(found.files, ["a.c", "libd.a"]);
        assert_eq!(found.libraries, ["z.lib", "m.lib"]);
        assert_eq!(found.left_out, ["-DC=$(id)", "-include e#.h"]);
    }

    /// A path of the tree starts with a slash off Windows, as the options of
    /// `cl` do.
    #[test]
    fn options_of_cl_are_respelled() {
        let temp = tempfile::tempdir().unwrap();
        let root = slash_text(&normalize_lexically(temp.path()));
        let found = read(
            temp.path(),
            true,
            &[
                "/nologo",
                "/Zi",
                "/D",
                "A=1",
                "/I",
                &format!("{root}/inc"),
                r"/Iinc\sub",
                "/std:c++17",
                "/Fe:",
                "out.exe",
                &format!(r"{root}\src\*.cpp"),
                r"lib\b.c",
                "user32.lib",
                "/link",
                "/OUT:x.exe",
                "Ws2_32.LIB",
            ],
        );
        assert_eq!(
            found.options.join(" ").replace(&root, "ROOT"),
            "-DA=1 -IROOT/inc -Iinc/sub -std=c++17"
        );
        let files: Vec<_> = found
            .files
            .iter()
            .map(|f| f.replace(&root, "ROOT"))
            .collect();
        assert_eq!(
            files,
            ["out.exe", "ROOT/src/*.cpp", "lib/b.c", "user32.lib"]
        );
        assert_eq!(found.libraries, ["user32.lib", "Ws2_32.LIB"]);
        assert_eq!(found.left_out, [""; 0]);
    }

    #[test]
    fn response_files_of_the_tree_are_read_as_the_compiler_reads_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        std::fs::create_dir_all(root.join("cfg")).unwrap();
        std::fs::write(temp.path().join("out.rsp"), "-DOUTSIDE").unwrap();
        std::fs::write(
            root.join("cfg/gcc.rsp"),
            "-DA=\\\"1\\\"\n'-DB=2 3' @cfg/more.rsp\r\n-DD @cfg/gcc.rsp",
        )
        .unwrap();
        std::fs::write(root.join("cfg/more.rsp"), "-DC").unwrap();
        let utf16: Vec<u8> = "\u{feff}/DA=\\\"1\\\"\r\n\"/DB=2 3\" x\\y.c"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        std::fs::write(root.join("cfg/cl.rsp"), utf16).unwrap();

        // The file names itself, which the compilers give up on as well.
        let found = read(
            &root,
            false,
            &["@../out.rsp", "@no.rsp", "@cfg/gcc.rsp", "a.c"],
        );
        assert_eq!(found.options[..4], ["-DA=\"1\"", "-DB=2 3", "-DC", "-DD"]);
        assert!(found.options.len() <= 4 * MAX_RESPONSE_FILES);
        assert_eq!(found.files, ["a.c"]);
        assert!(!format!("{found:?}").contains("OUTSIDE"));
        assert!(found.left_out.contains(&"@../out.rsp".to_owned()));
        assert!(found.left_out.contains(&"@no.rsp".to_owned()));

        let found = read(&root, true, &["@cfg/cl.rsp"]);
        assert_eq!(found.options, ["-DA=\"1\"", "-DB=2 3"]);
        assert_eq!(found.files, ["x/y.c"]);
    }
}
