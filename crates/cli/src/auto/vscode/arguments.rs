// SPDX-License-Identifier: Apache-2.0

//! Compiler command lines: the options of one that matter to a harness build,
//! and the files and libraries it names.

use std::collections::VecDeque;
use std::path::Path;

use harness_gen::build_safety::is_compile_flag_usable;

use super::tree::Tree;
use super::TEXT_WORK;
use crate::auto::build_probe::decode_response_file;
use crate::auto::jsonc::read_bytes;
use crate::auto::msbuild_import::{resolve_path, slash_text};
use crate::generate_harness::{
    split_windows_command_line, tokenize_response_file, translate_msvc_compile_arguments,
};

/// How many response files one command line may read, and how many bytes they may
/// have together.
const MAX_RESPONSE_FILES: usize = 32;
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// How many libraries one command line may link.
const MAX_LIBRARIES: usize = 256;

/// What a compiler command line says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Arguments {
    /// The options that may shape how a source is compiled, in the spelling of
    /// GCC and clang, with absolute paths.
    pub options: Vec<String>,
    /// The words that name files.
    pub files: Vec<String>,
    /// The libraries it links, as `name.lib`.
    pub libraries: Vec<String>,
    /// What could not be used: response files that are not in the tree,
    /// options that choose a toolchain, those no Makefile can hold, and what is
    /// over a limit.
    pub left_out: Vec<String>,
    /// How much work it was to read: the bytes of its words, and [`TEXT_WORK`]
    /// for each.
    pub work: usize,
}

/// What the operand of an option is.
#[derive(Clone, Copy)]
enum Operand {
    Macro,
    Directory,
    Header,
    Library,
    /// Where a compiler has its headers and tools. A harness is built with
    /// bhf's compiler, which has its own.
    Toolchain,
    /// Something a harness build does without.
    Unused,
}

/// Options with an operand, which is the rest of the word or else the next one.
/// Of two that start alike, the longer one comes first.
const OPTIONS: [(Operand, &[&str]); 7] = [
    (
        Operand::Unused,
        &[
            "-o", "-x", "-T", "-u", "-z", "-e", "-B", "-F", "-L", "-MF", "-MT", "-MQ", "-MJ",
            "-Wl,", "-arch", "-rpath", "-specs", "-mllvm", "-target", "--param", "-Xclang",
        ],
    ),
    (
        Operand::Unused,
        &[
            "--target",
            "-Xlinker",
            "-Xassembler",
            "-Xpreprocessor",
            "-Xanalyzer",
            "-dependency-file",
            "-framework",
            "-iframework",
            "-include-pch",
            "-install_name",
            "-ivfsoverlay",
        ],
    ),
    (
        Operand::Toolchain,
        &[
            "--sysroot",
            "-isysroot",
            "--gcc-toolchain",
            "--gcc-install-dir",
        ],
    ),
    (Operand::Macro, &["-D", "-U"]),
    (
        Operand::Directory,
        &["-I", "-isystem", "-iquote", "-idirafter"],
    ),
    (Operand::Header, &["-include", "-imacros"]),
    (Operand::Library, &["-l"]),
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
        found.work = words.iter().map(|word| TEXT_WORK + word.len()).sum();
        if speaks_cl {
            let is_library = |word: &&String| {
                !word.starts_with(['/', '-']) && word.to_ascii_lowercase().ends_with(".lib")
            };
            found.libraries = words.iter().filter(is_library).cloned().collect();
            words = respelled(tree, &words, directory);
        }
        found.sort(words, directory);
        found.keep_last_standards();
        found.limit_libraries();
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
        let mut files_left = MAX_RESPONSE_FILES;
        let mut bytes_left = MAX_RESPONSE_BYTES;
        let mut queue = VecDeque::from(words);
        let mut out = Vec::new();
        while let Some(word) = queue.pop_front() {
            let Some(name) = word.strip_prefix('@') else {
                out.push(word);
                continue;
            };
            let path = resolve_path(directory, name);
            let is_read = files_left > 0 && tree.holds(&path);
            files_left = files_left.saturating_sub(1);
            let content = is_read.then(|| read_bytes(&path, bytes_left).ok());
            let Some(content) = content.flatten() else {
                self.left_out.push(word);
                continue;
            };
            bytes_left -= content.len() as u64;
            let text = decode_response_file(&content);
            let inner = match speaks_cl {
                true => split_windows_command_line(&text),
                false => tokenize_response_file(&text),
            };
            for word in inner.into_iter().rev() {
                queue.push_front(word);
            }
        }
        out
    }

    /// Keep the last standard of each language: it is the one that counts, and
    /// a source is given only one for its language.
    fn keep_last_standards(&mut self) {
        let mut has_standard = [false; 2];
        self.options.reverse();
        self.options.retain(|option| {
            let standard = option.strip_prefix("-std=");
            standard.is_none_or(|standard| {
                let is_for_cpp = standard.contains("++");
                !std::mem::replace(&mut has_standard[usize::from(is_for_cpp)], true)
            })
        });
        self.options.reverse();
    }

    /// Keep no more libraries than [`MAX_LIBRARIES`].
    fn limit_libraries(&mut self) {
        let over = self.libraries.len().saturating_sub(MAX_LIBRARIES);
        if over > 0 {
            self.libraries.truncate(MAX_LIBRARIES);
            self.left_out.push(format!("{over} of its libraries"));
        }
    }

    /// Tell the options in `words`, in the GCC spelling, from the files. Paths
    /// are given from `directory`.
    fn sort(&mut self, words: Vec<String>, directory: &Path) {
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            let mut options = OPTIONS
                .iter()
                .flat_map(|(kind, names)| names.iter().map(|name| (*name, *kind)));
            if let Some((name, kind)) = options.find(|(name, _)| word.starts_with(name)) {
                let operand = match &word[name.len()..] {
                    "" => words.next(),
                    joined => Some(joined.to_owned()),
                };
                if let Some(operand) = operand {
                    self.add_operand(name, kind, &operand, directory);
                }
            } else if word.starts_with('-') {
                self.add_option(vec![word]);
            } else {
                self.files.push(word);
            }
        }
    }

    /// Add the option `name` with its `operand`.
    fn add_operand(&mut self, name: &str, kind: Operand, operand: &str, directory: &Path) {
        let path = || resolve_path(directory, operand);
        match kind {
            Operand::Macro => self.add_option(vec![format!("{name}{operand}")]),
            Operand::Directory if name == "-I" => {
                self.add_option(vec![format!("-I{}", slash_text(&path()))]);
            }
            Operand::Directory => self.add_option(vec![name.to_owned(), slash_text(&path())]),
            // One that is not there may be a header of the compiler.
            Operand::Header if path().is_file() => {
                self.add_option(vec![name.to_owned(), slash_text(&path())]);
            }
            Operand::Header => {
                self.add_option(vec![name.to_owned(), operand.replace('\\', "/")]);
            }
            Operand::Library => self.libraries.push(format!("{operand}.lib")),
            Operand::Toolchain if operand.starts_with('=') => {
                self.left_out.push(format!("{name}{operand}"));
            }
            Operand::Toolchain => self.left_out.push(format!("{name} {operand}")),
            Operand::Unused => {}
        }
    }

    fn add_option(&mut self, option: Vec<String>) {
        if option.iter().all(|word| is_compile_flag_usable(word)) {
            self.options.extend(option);
        } else {
            self.left_out.push(option.join(" "));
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

    /// The options of `found` as one line, the root of the tree as `ROOT`.
    fn options(root: &Path, found: &Arguments) -> String {
        let root = slash_text(&normalize_lexically(root));
        found.options.join(" ").replace(&root, "ROOT")
    }

    #[test]
    fn options_are_told_from_files_and_libraries() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("own.h"), "").unwrap();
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
                "-isystem/opt/../sys",
                "-include",
                "own.h",
                "-include",
                "iostream",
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
        // On Windows it is on the drive of the tree.
        let rooted = slash_text(&resolve_path(temp.path(), "/sys"));
        assert_eq!(
            options(temp.path(), &found),
            format!(
                "-c -Wall -DA=1 -DB -IROOT/inc/sub -IROOT/lib -isystem ROOT/sys -isystem {rooted} \
                 -include ROOT/own.h -include iostream -std=c11"
            )
        );
        assert_eq!(found.files, ["a.c", "libd.a"]);
        assert_eq!(found.libraries, ["z.lib", "m.lib"]);
        assert_eq!(found.left_out, ["-DC=$(id)", "-include e#.h"]);
    }

    /// Every source a command names has a list of its libraries.
    #[test]
    fn a_command_links_not_too_many_libraries() {
        let temp = tempfile::tempdir().unwrap();
        for (speaks_cl, start, end) in [(false, "-lx", ""), (true, "x", ".lib")] {
            let named = (0..MAX_LIBRARIES + 3).map(|index| format!("{start}{index}{end}"));
            let named: Vec<String> = named.collect();
            let named: Vec<&str> = named.iter().map(String::as_str).collect();
            let found = read(temp.path(), speaks_cl, &named);
            assert_eq!(found.libraries.len(), MAX_LIBRARIES);
            assert_eq!(found.libraries[0], "x0.lib");
            assert_eq!(found.left_out, ["3 of its libraries"]);
        }
    }

    /// A standard that is not for the language of a source is looked at and
    /// left out for each source again.
    #[test]
    fn a_command_has_one_standard_for_each_language() {
        let temp = tempfile::tempdir().unwrap();
        let named = [
            "-std=c++17",
            "-DA",
            "-std=c99",
            "-std=gnu++20",
            "-std=c11",
            "-Wall",
        ];
        let found = read(temp.path(), false, &named);
        assert_eq!(found.options, ["-DA", "-std=gnu++20", "-std=c11", "-Wall"]);
    }

    /// An option whose operand is not known to be one takes the word after it
    /// for its own in every later reading of the command.
    #[test]
    fn an_operand_is_neither_a_file_nor_an_option() {
        let temp = tempfile::tempdir().unwrap();
        for option in [
            "-o",
            "-MF",
            "-dependency-file",
            "-include-pch",
            "-isysroot",
            "--sysroot",
            "--gcc-toolchain",
            "--gcc-install-dir",
            "-target",
            "--target",
            "-iframework",
            "-ivfsoverlay",
            "-B",
            "-F",
            "-specs",
            "-mllvm",
            "-Xclang",
        ] {
            let found = read(temp.path(), false, &[option, "b.c", "-DMODE=3", "a.c"]);
            assert_eq!(found.options, ["-DMODE=3"], "{option}");
            assert_eq!(found.files, ["a.c"], "{option}");
        }
    }

    /// The harness is built with bhf's compiler, which has headers and tools of
    /// its own.
    #[test]
    fn another_toolchain_is_left_out_and_named() {
        let temp = tempfile::tempdir().unwrap();
        let words = [
            "--sysroot",
            "sdk",
            "-DA",
            "--sysroot=/sdk",
            "-isysroot",
            "/mac",
        ];
        let found = read(temp.path(), false, &words);
        assert_eq!(found.options, ["-DA"]);
        let named = ["--sysroot sdk", "--sysroot=/sdk", "-isysroot /mac"];
        assert_eq!(found.left_out, named);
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
            options(temp.path(), &found),
            "-DA=1 -IROOT/inc -IROOT/inc/sub -std=c++17"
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

    /// A file may be named any number of times.
    #[test]
    fn the_response_files_of_a_command_are_bounded_together() {
        let temp = tempfile::tempdir().unwrap();
        let count = MAX_RESPONSE_BYTES as usize / 4 / 3;
        std::fs::write(temp.path().join("a.rsp"), "-DA ".repeat(count)).unwrap();
        let words = ["@a.rsp", "@a.rsp", "@a.rsp", "@a.rsp", "a.c"];
        let found = read(temp.path(), false, &words);
        assert_eq!(found.options.len(), 3 * count);
        assert_eq!(found.left_out, ["@a.rsp"]);
        assert_eq!(found.files, ["a.c"]);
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
