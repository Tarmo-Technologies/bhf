// SPDX-License-Identifier: Apache-2.0

//! The `#include` lines a generated C or C++ driver opens with: the project's
//! headers, or the target's whole source file when the harness has to see what
//! only that file declares.

use serde::Serialize;
use std::path::{Component, Path, PathBuf};

use crate::build_safety::{ensure_build_path_safe, make_path};
use crate::HarnessGenError;

/// The C driver's file name, in its harness directory.
pub const C_DRIVER: &str = "main.c";
/// The C++ driver's file name, in its harness directory.
pub const CPP_DRIVER: &str = "main.cpp";

/// One file a driver includes, as the templates render it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TargetInclude {
    /// The name between the quotes.
    path: String,
    /// A source file rather than a header.
    whole_source: bool,
    /// The file has a `main` that would collide with the driver's.
    has_main: bool,
}

/// How `driver` has to spell `include` so the compiler opens the project's file.
///
/// A quoted include is looked up beside the including file first, so in the
/// driver `main.c` the name `main.c` is the driver itself, and it includes
/// itself until the compiler gives up. Such a name is spelled as the absolute
/// path of the project's file: `source_path` when that is the file meant, else
/// the first one in `include_dirs`. Names differing in case are the same file
/// on Windows and macOS. Any other include keeps its name.
pub fn driver_include(
    driver: &str,
    include: &str,
    source_path: &Path,
    include_dirs: &[PathBuf],
) -> String {
    let mut parts = Path::new(include)
        .components()
        .filter(|part| *part != Component::CurDir);
    let (Some(Component::Normal(name)), None) = (parts.next(), parts.next()) else {
        return include.to_owned();
    };
    if !name.eq_ignore_ascii_case(driver) {
        return include.to_owned();
    }
    if source_path.file_name() == Some(name) {
        return make_path(source_path);
    }
    include_dirs
        .iter()
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .map_or_else(|| include.to_owned(), |path| make_path(&path))
}

/// The includes `driver` renders for `includes`.
pub(crate) fn target_includes(
    driver: &str,
    includes: &[String],
    source_path: &Path,
    include_dirs: &[PathBuf],
) -> Result<Vec<TargetInclude>, HarnessGenError> {
    includes
        .iter()
        .map(|include| {
            let path = driver_include(driver, include, source_path, include_dirs);
            ensure_build_path_safe("include name", &path)?;
            let whole_source = is_source_name(include);
            Ok(TargetInclude {
                has_main: whole_source && has_main(include, source_path, include_dirs),
                whole_source,
                path,
            })
        })
        .collect()
}

/// Whether `include` names the target's own source file, which the harness then
/// contains and must not be linked beside.
pub(crate) fn names_source(include: &str, source_path: &Path) -> bool {
    is_source_name(include) && source_path.file_name() == Path::new(include).file_name()
}

fn is_source_name(include: &str) -> bool {
    Path::new(include)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "c" | "cc" | "cpp" | "cxx" | "c++" | "cu"
            )
        })
}

fn has_main(include: &str, source_path: &Path, include_dirs: &[PathBuf]) -> bool {
    let own = names_source(include, source_path).then(|| source_path.to_path_buf());
    own.into_iter()
        .chain(include_dirs.iter().map(|dir| dir.join(include)))
        .find_map(|path| std::fs::read(path).ok())
        .is_some_and(|text| {
            crate::cpp_generate::declares_identifier(&String::from_utf8_lossy(&text), "main")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> Vec<PathBuf> {
        vec![PathBuf::from("/proj")]
    }

    #[test]
    fn a_source_named_like_the_driver_is_spelled_by_its_path() {
        let spelled =
            |driver, include, source| driver_include(driver, include, Path::new(source), &dirs());
        assert_eq!(spelled(C_DRIVER, "main.c", "/proj/main.c"), "/proj/main.c");
        assert_eq!(
            spelled(C_DRIVER, "./main.c", "/proj/main.c"),
            "/proj/main.c"
        );
        assert_eq!(
            spelled(CPP_DRIVER, "main.cpp", "/proj/main.cpp"),
            "/proj/main.cpp"
        );
        // `Main.c` is `main.c` where file names ignore case.
        assert_eq!(spelled(C_DRIVER, "Main.c", "/proj/Main.c"), "/proj/Main.c");
    }

    #[test]
    fn every_other_include_keeps_its_name() {
        for (driver, include, source) in [
            (C_DRIVER, "record.c", "/proj/record.c"),
            (C_DRIVER, "domain.c", "/proj/domain.c"),
            (C_DRIVER, "tool/main.c", "/proj/tool/main.c"),
            (C_DRIVER, "main.h", "/proj/main.c"),
            (CPP_DRIVER, "main.cc", "/proj/main.cc"),
            (CPP_DRIVER, "main.c", "/proj/main.c"),
            // Not the target's file, and in none of the include directories.
            (C_DRIVER, "main.c", "/proj/record.c"),
        ] {
            assert_eq!(
                driver_include(driver, include, Path::new(source), &dirs()),
                include
            );
        }
    }

    #[test]
    fn a_driver_named_file_that_the_target_includes_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("main.c");
        std::fs::write(&other, "int helper;\n").unwrap();
        let include_dirs = [PathBuf::from("/none"), dir.path().to_path_buf()];
        assert_eq!(
            driver_include(
                C_DRIVER,
                "main.c",
                Path::new("/proj/test_main.c"),
                &include_dirs
            ),
            make_path(&other)
        );
    }

    #[test]
    fn a_whole_source_with_a_main_is_told_from_a_header() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("tool.cpp");
        std::fs::write(&tool, "int score();\nint main() { return score(); }\n").unwrap();
        std::fs::write(dir.path().join("lib.cpp"), "int domain(int);\n").unwrap();
        std::fs::write(dir.path().join("tool.h"), "int main(int);\n").unwrap();
        let includes = ["tool.h", "lib.cpp", "tool.cpp"].map(str::to_owned);
        let planned =
            target_includes(CPP_DRIVER, &includes, &tool, &[dir.path().to_path_buf()]).unwrap();
        let flags: Vec<_> = planned
            .iter()
            .map(|include| (include.whole_source, include.has_main))
            .collect();
        assert_eq!(flags, [(false, false), (true, false), (true, true)]);
    }
}
