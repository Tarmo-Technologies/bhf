// SPDX-License-Identifier: Apache-2.0

//! bhf in a compiler's place, as `make` finds it in a sweep: it makes what the
//! compiler makes, and has the compiler make no object twice.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn clang_available() -> bool {
    let runs = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    support::require_tool(runs, "clang")
}

/// A project, harness directories beside it, and a `clang` that writes down
/// how it was called.
struct Sweep {
    root: TestDir,
}

impl Sweep {
    /// None without a clang to run.
    fn new(name: &str) -> Option<Self> {
        if !clang_available() {
            eprintln!("skipping: no clang");
            return None;
        }
        let root = TestDir::new(&format!("object cache {name}"));
        let tools = root.join("tools");
        fs::create_dir_all(&tools).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let path = std::env::var("PATH").unwrap();
        fs::write(
            tools.join("clang"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nPATH='{path}' exec clang \"$@\"\n",
                root.join("calls").display()
            ),
        )
        .unwrap();
        fs::set_permissions(tools.join("clang"), fs::Permissions::from_mode(0o755)).unwrap();
        let links = root.join("cache/bin");
        fs::create_dir_all(&links).unwrap();
        symlink(env!("CARGO_BIN_EXE_bhf"), links.join("clang")).unwrap();
        Some(Self { root })
    }

    fn write(&self, path: &str, text: &str) -> PathBuf {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        // As a harness is written before `make` starts.
        std::thread::sleep(std::time::Duration::from_millis(20));
        path
    }

    /// `clang args` in `dir`, by the compiler itself or by bhf in its place.
    fn clang(&self, dir: &str, args: &[&str], through_bhf: bool) -> Command {
        let mut dirs = vec![self.root.join("tools")];
        if through_bhf {
            dirs.insert(0, self.root.join("cache/bin"));
        }
        dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
        // By a shell, as make has its recipes run.
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "exec clang \"$@\"", "sh"])
            .args(args)
            .current_dir(self.root.join(dir))
            .env("PATH", std::env::join_paths(dirs).unwrap())
            .env("BHF_OBJECT_CACHE", self.root.join("cache"))
            .stdin(Stdio::null());
        command
    }

    /// Build `main` in the harness directory `dir` with `flags` from `main.c`
    /// and the project's `sources`.
    fn build(&self, dir: &str, flags: &[&str], sources: &[&str]) -> Output {
        self.build_with(dir, flags, sources, true)
    }

    fn build_with(&self, dir: &str, flags: &[&str], sources: &[&str], through_bhf: bool) -> Output {
        let sources: Vec<String> = sources
            .iter()
            .map(|source| self.root.join("src").join(source).display().to_string())
            .collect();
        let mut args = flags.to_vec();
        args.extend(["-O1", "-g", "-I", ".", "-o", "main", "main.c"]);
        args.extend(sources.iter().map(String::as_str));
        args.extend(["-Wl,--gc-sections", "-lm"]);
        self.clang(dir, &args, through_bhf).output().unwrap()
    }

    fn built(&self, dir: &str, flags: &[&str], sources: &[&str]) {
        let output = self.build(dir, flags, sources);
        assert!(output.status.success(), "{}", stderr(&output));
    }

    fn exit_code(&self, dir: &str) -> i32 {
        // Where a coverage build writes its profile.
        let dir = self.root.join(dir);
        let mut main = Command::new(dir.join("main"));
        main.current_dir(dir).status().unwrap().code().unwrap()
    }

    /// How often the compiler has compiled `source` since the last time.
    fn compiles(&self, source: &str) -> usize {
        let calls = fs::read_to_string(self.root.join("calls")).unwrap_or_default();
        let _ = fs::remove_file(self.root.join("calls"));
        calls
            .lines()
            .filter(|call| {
                let words: Vec<&str> = call.split(' ').collect();
                words.contains(&"-c") && call.contains(source)
            })
            .count()
    }

    fn units(&self, extension: &str) -> Vec<PathBuf> {
        fs::read_dir(self.root.join("cache/units"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|e| e == extension))
            .collect()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const MAIN: &str = "int part(void);\nint main(void) { return part(); }\n";

#[test]
fn an_object_serves_every_harness_that_links_it() {
    let Some(sweep) = Sweep::new("serves every harness") else {
        return;
    };
    sweep.write("src/part.h", "#define PART 7\n");
    sweep.write(
        "src/part.c",
        "#include \"part.h\"\nint part(void) { return PART; }\n",
    );
    sweep.write("h1/main.c", MAIN);
    sweep.write(
        "h2/main.c",
        "int part(void);\nint main(void) { return part() + 1; }\n",
    );

    sweep.built("h1", &[], &["part.c"]);
    assert_eq!(sweep.compiles("part.c"), 1);
    sweep.built("h2", &[], &["part.c"]);
    assert_eq!(sweep.compiles("part.c"), 0);
    assert_eq!((sweep.exit_code("h1"), sweep.exit_code("h2")), (7, 8));

    // Other flags make another object; an include dir given twice does not.
    sweep.built("h1", &["-fsanitize=address"], &["part.c"]);
    assert_eq!(sweep.compiles("part.c"), 1);
    sweep.built("h1", &["-DUNUSED"], &["part.c"]);
    assert_eq!(sweep.compiles("part.c"), 1);
    sweep.built("h1", &["-I", "."], &["part.c"]);
    assert_eq!(sweep.compiles(".c"), 0);

    // Its own source is compiled again when it has changed, and that alone.
    sweep.write(
        "h1/main.c",
        "int part(void);\nint main(void) { return part() + 2; }\n",
    );
    sweep.built("h1", &[], &["part.c"]);
    assert_eq!(sweep.compiles(".c"), 1);
    assert_eq!(sweep.exit_code("h1"), 9);
}

#[test]
fn an_object_is_left_when_what_it_was_made_from_has_changed() {
    let Some(sweep) = Sweep::new("changed") else {
        return;
    };
    sweep.write("h/main.c", MAIN);
    let part = |text: &str| sweep.write("src/part.c", text);
    let builds_to = |expected: i32, why: &str| {
        sweep.built("h", &["-idirafter", "../src/later"], &["part.c"]);
        assert_eq!(sweep.exit_code("h"), expected, "{why}");
        sweep.compiles("part.c")
    };

    part("#include <size.h>\nint part(void) { return SIZE; }\n");
    sweep.write("src/later/size.h", "#define SIZE 1\n");
    assert_eq!(builds_to(1, "first"), 1);
    assert_eq!(builds_to(1, "nothing changed"), 0);
    sweep.write("src/later/size.h", "#define SIZE 2\n");
    assert_eq!(builds_to(2, "the header changed"), 1);
    part("#include <size.h>\nint part(void) { return SIZE + 1; }\n");
    assert_eq!(builds_to(3, "the source changed"), 1);
    let shadow = sweep.write("h/size.h", "#define SIZE 10\n");
    assert_eq!(builds_to(11, "a header is found earlier"), 1);
    fs::remove_file(shadow).unwrap();
    assert_eq!(builds_to(3, "it is gone again"), 1);

    part("#if __has_include(\"extra.h\")\nint part(void) { return 5; }\n#else\nint part(void) { return 6; }\n#endif\n");
    assert_eq!(builds_to(6, "no extra.h"), 1);
    let extra = sweep.write("src/extra.h", "");
    assert_eq!(builds_to(5, "extra.h has appeared"), 1);
    fs::remove_file(extra).unwrap();
    assert_eq!(builds_to(6, "extra.h has gone"), 1);

    // The time of the compile is in the object, so it is not kept.
    part("const char *built = __TIME__;\nint part(void) { return built[0] != 0; }\n");
    assert_eq!(builds_to(1, "the time"), 1);
    assert_eq!(builds_to(1, "the time again"), 1);
}

#[test]
fn a_header_of_one_harness_does_not_reach_another() {
    let Some(sweep) = Sweep::new("own headers") else {
        return;
    };
    sweep.write(
        "src/part.c",
        "#include <config.h>\nint part(void) { return CONFIG; }\n",
    );
    for (dir, value) in [("h1", 21), ("h2", 22), ("h3", 21)] {
        sweep.write(&format!("{dir}/main.c"), MAIN);
        sweep.write(
            &format!("{dir}/config.h"),
            &format!("#define CONFIG {value}\n"),
        );
        sweep.built(dir, &[], &["part.c"]);
        assert_eq!(sweep.exit_code(dir), value);
        assert_eq!(sweep.compiles("part.c"), 1, "{dir}");
    }
    sweep.built("h1", &[], &["part.c"]);
    assert_eq!(sweep.exit_code("h1"), 21);
    assert_eq!(sweep.compiles(".c"), 0);
}

/// What the repair loop reads is what the compiler itself would have said.
#[test]
fn a_build_says_what_the_compiler_says() {
    let Some(sweep) = Sweep::new("says the same") else {
        return;
    };
    sweep.write("h/main.c", MAIN);
    sweep.write("src/warns.c", "int part(void) { int unused; return 0; }\n");
    sweep.write(
        "src/calls.c",
        "int gone(void);\nint part(void) { return gone(); }\n",
    );
    sweep.write("src/broken.c", "int broken(void) { return nothing; }\n");
    sweep.write("src/headless.c", "#include \"missing.h\"\n");
    // The linker names an object by a path of its own.
    let without_paths = |output: &Output| {
        let said = stderr(output);
        let lines = said.lines();
        let lines = lines.map(|line| line[line.find(".o:").unwrap_or(0)..].to_owned());
        (lines.collect::<Vec<_>>(), output.status.code())
    };
    for sources in [
        &["warns.c"][..],
        &["calls.c"],
        &["broken.c", "headless.c", "warns.c"],
        &["warns.c", "calls.c"],
    ] {
        let by_itself = sweep.build_with("h", &["-Wall"], sources, false);
        for again in [false, true] {
            let through_bhf = sweep.build("h", &["-Wall"], sources);
            assert_eq!(
                without_paths(&through_bhf),
                without_paths(&by_itself),
                "{sources:?}, again: {again}"
            );
        }
    }
    let part = sweep.root.join("src/warns.c").display().to_string();
    for args in [
        &["--version"][..],
        &["-dM", "-E", "-x", "c", "/dev/null"],
        &["-c", "no-such-file.c", "-o", "x.o"],
        &["-Wall", "-c", &part, "-o", "x.o"],
        &["-no-such-option", "-o", "main", "main.c"],
        &[
            "-Wall",
            "-O1",
            "-g",
            "-I",
            ".",
            "-fsyntax-only",
            "main.c",
            &part,
        ],
    ] {
        let by_itself = sweep.clang("h", args, false).output().unwrap();
        let through_bhf = sweep.clang("h", args, true).output().unwrap();
        assert_eq!(stderr(&through_bhf), stderr(&by_itself), "{args:?}");
        assert_eq!(through_bhf.stdout, by_itself.stdout, "{args:?}");
        assert_eq!(through_bhf.status, by_itself.status, "{args:?}");
    }
}

/// A source can make the compiler print without end. bhf keeps the two ends of
/// what a build says, and so does the launcher, for all the units of a command.
#[test]
fn what_the_compiles_of_a_command_say_has_a_bound() {
    let Some(sweep) = Sweep::new("says too much") else {
        return;
    };
    const BOUND: usize = 64 * 1024;
    let noise = format!("#pragma GCC warning \"{}\"\n", "noise ".repeat(200)).repeat(100);
    sweep.write("h/main.c", MAIN);
    for (source, function) in [("part.c", "part"), ("more.c", "more")] {
        let text = format!("{noise}int {function}(void) {{ int {function}_unused; return 4; }}\n");
        sweep.write(&format!("src/{source}"), &text);
    }
    let sources = ["src/part.c", "src/more.c"].map(|s| sweep.root.join(s).display().to_string());
    let args = ["-Wall", "-o", "main", "main.c", &sources[0], &sources[1]];
    for again in [false, true] {
        let output = sweep
            .clang("h", &args, true)
            .env("BHF_MAX_SUBPROCESS_OUTPUT_BYTES", BOUND.to_string())
            .output()
            .unwrap();
        let said = stderr(&output);
        assert!(output.status.success(), "{said}");
        assert_eq!(sweep.exit_code("h"), 4);
        assert!(said.len() < BOUND + 1024, "{} bytes", said.len());
        assert!(said.contains("output truncated"), "again: {again}");
        // The start of what the first one said, and the end of the last.
        assert!(said.lines().next().unwrap().contains("part.c:1:"));
        assert!(said.contains("more_unused"));
        // What it said is not known, so it cannot be said again.
        assert_eq!(sweep.compiles("/part.c"), 1, "again: {again}");
    }
}

/// The repairs of each harness write the macros a source lacks to a header in
/// the harness directory, which is forced into every source.
#[test]
fn a_forced_header_of_macros_counts_by_what_it_says() {
    let Some(sweep) = Sweep::new("forced header") else {
        return;
    };
    sweep.write("src/part.c", "int part(void) { return PART; }\n");
    let compiles = |dir: &str, header: &str, flags: &[&str]| {
        sweep.write(&format!("{dir}/main.c"), MAIN);
        let header = sweep.write(&format!("{dir}/repairs/defines.h"), header);
        let mut flags = flags.to_vec();
        flags.extend(["-include", header.to_str().unwrap()]);
        sweep.built(dir, &flags, &["part.c"]);
        (sweep.compiles("part.c"), sweep.exit_code(dir))
    };
    let macros = "/* What the sources lack. */\n#define PART 5\n";
    assert_eq!(compiles("h1", macros, &[]), (1, 5));
    assert_eq!(compiles("h2", macros, &[]), (0, 5), "the same macros");
    assert_eq!(compiles("h3", "#define PART 6\n", &[]), (1, 6));
    assert_eq!(compiles("h2", macros, &[]), (0, 5), "each text has its own");

    // The place of a header shows where it declares something, in a coverage
    // mapping and in what the compiler says.
    let declares = "#define PART 5\nstatic inline int more(void) { return 0; }\n";
    let twice = "#define PART 5\n#define PART 5 + 0\n";
    let coverage: &[&str] = &["-fprofile-instr-generate", "-fcoverage-mapping"];
    for (header, flags) in [(declares, &[][..]), (macros, coverage), (twice, &[])] {
        assert_eq!(compiles("h1", header, flags), (1, 5), "{header}{flags:?}");
        assert_eq!(compiles("h2", header, flags), (1, 5), "{header}{flags:?}");
        assert_eq!(compiles("h1", header, flags), (0, 5), "{header}{flags:?}");
    }
}

#[test]
fn a_syntax_check_asks_only_about_what_is_not_known_to_pass() {
    let Some(sweep) = Sweep::new("syntax check") else {
        return;
    };
    sweep.write("h/main.c", MAIN);
    sweep.write("src/part.c", "int part(void) { return 0; }\n");
    let more = sweep.write("src/more.c", "int more(void) { return 0; }\n");
    sweep.built("h", &[], &["part.c"]);
    sweep.compiles("");
    let part = sweep.root.join("src/part.c").display().to_string();
    let more = more.display().to_string();
    let args = [
        "-O1",
        "-g",
        "-I",
        ".",
        "-fsyntax-only",
        "main.c",
        &part,
        &more,
    ];
    let checked = || {
        let check = sweep.clang("h", &args, true).output().unwrap();
        let calls = fs::read_to_string(sweep.root.join("calls")).unwrap_or_default();
        let _ = fs::remove_file(sweep.root.join("calls"));
        let asked = ["main.c", "part.c", "more.c"].map(|source| calls.contains(source));
        (check.status.success(), asked)
    };
    assert_eq!(
        checked(),
        (true, [false, false, true]),
        "no object of more.c"
    );
    assert_eq!(checked(), (true, [false; 3]), "it has passed");
    sweep.write("src/more.c", "int more(void) { return nothing; }\n");
    for _ in 0..2 {
        assert_eq!(checked(), (false, [false, false, true]), "it has an error");
    }
    // It has passed the check, and there is still no object of it.
    sweep.write("src/more.c", "int more(void) { return 1; }\n");
    assert_eq!(checked(), (true, [false, false, true]));
    sweep.built("h", &[], &["part.c", "more.c"]);
    assert_eq!(sweep.compiles("more.c"), 1);
}

#[test]
fn builds_at_the_same_time_wait_for_one_object() {
    let Some(sweep) = Sweep::new("at the same time") else {
        return;
    };
    let slow: String = (0..3000)
        .map(|n| {
            format!(
                "int part{n}(int x) {{ return x * {n} + (x >> {}); }}\n",
                n % 31
            )
        })
        .collect();
    sweep.write(
        "src/part.c",
        &format!("{slow}int part(void) {{ return 4; }}\n"),
    );
    let dirs = ["h1", "h2", "h3", "h4"];
    for dir in dirs {
        sweep.write(&format!("{dir}/main.c"), MAIN);
    }
    std::thread::scope(|scope| {
        for dir in dirs {
            let sweep = &sweep;
            scope.spawn(move || sweep.built(dir, &[], &["part.c"]));
        }
    });
    assert_eq!(dirs.map(|dir| sweep.exit_code(dir)), [4; 4]);
    assert_eq!(sweep.compiles("part.c"), 1);
}

/// A run that was cut off, or a full disk, can leave a file half written.
#[test]
fn a_damaged_object_is_made_again() {
    let Some(sweep) = Sweep::new("damaged") else {
        return;
    };
    sweep.write("h/main.c", MAIN);
    sweep.write("src/part.c", "int part(void) { return 3; }\n");
    for (extension, damage) in [("o", ""), ("json", ""), ("json", "{\"read\":[")] {
        sweep.built("h", &[], &["part.c"]);
        sweep.compiles("");
        for path in sweep.units(extension) {
            fs::remove_file(&path).unwrap();
            fs::write(&path, damage).unwrap();
        }
        sweep.built("h", &[], &["part.c"]);
        assert_eq!(sweep.exit_code("h"), 3);
        assert_eq!(sweep.compiles("part.c"), 1, "{extension}: {damage:?}");
    }
    let left: Vec<_> = fs::read_dir(sweep.root.join("cache/tmp"))
        .unwrap()
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The object a Makefile asks for is a file of its own: `objcopy` or `strip`
/// in a harness directory does not reach the other ones.
#[test]
fn a_written_object_is_not_the_kept_one() {
    let Some(sweep) = Sweep::new("own file") else {
        return;
    };
    let part = sweep.write("src/part.c", "int part(void) { return 3; }\n");
    let args = [
        "-x",
        "c",
        "-O2",
        "-c",
        "-o",
        "part.o",
        part.to_str().unwrap(),
    ];
    for dir in ["h1", "h2"] {
        fs::create_dir_all(sweep.root.join(dir)).unwrap();
        let output = sweep.clang(dir, &args, true).output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        fs::write(sweep.root.join(dir).join("part.o"), "overwritten").unwrap();
        let output = sweep.clang(dir, &args, true).output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        let object = fs::read(sweep.root.join(dir).join("part.o")).unwrap();
        assert!(object.starts_with(b"\x7fELF"), "{dir}");
    }
    assert_eq!(sweep.compiles("part.c"), 1);
}
