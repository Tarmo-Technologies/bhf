// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The Python interpreter: Windows' installer provides `python`, not `python3`.
const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

#[test]
fn docs_site_workflow_builds_and_deploys_github_pages() {
    let workflow = read(repo_root().join(".github/workflows/docs-site.yml"));

    assert!(workflow.contains("name: Docs Site"));
    assert!(workflow.contains("pull_request:"));
    assert!(workflow.contains("push:"));
    assert!(workflow.contains("branches: [main]"));
    assert!(workflow.contains("python3 scripts/docs/build-site.py --out target/docs-site"));
    // Actions are pinned to a commit SHA (supply-chain hardening); Dependabot
    // bumps the pin + version comment, so assert the action is referenced rather
    // than a specific tag/SHA.
    assert!(workflow.contains("uses: actions/configure-pages@"));
    assert!(workflow.contains("uses: actions/upload-pages-artifact@"));
    assert!(workflow.contains("uses: actions/deploy-pages@"));
    assert!(workflow.contains("vars.BHF_PAGES_ENABLED == 'true'"));
    assert!(workflow.contains("contents: read"));
    assert!(workflow.contains("pages: write"));
    assert!(workflow.contains("id-token: write"));
    assert!(workflow.contains(
        "github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.BHF_PAGES_ENABLED == 'true'"
    ));
}

#[test]
fn primary_product_surfaces_do_not_use_ada_first_positioning() {
    let root = repo_root();
    let checked = [
        "README.md",
        "ROADMAP.md",
        "docs/README.md",
        "docs/internals/architecture.md",
        "docs/auto.md",
        "docs/c-cpp.md",
        "crates/cli/src/lib.rs",
    ];

    for rel in checked {
        let source = read(root.join(rel));
        assert!(
            !source.contains("Ada-first") && !source.contains("Ada first."),
            "{rel} should position BHF as a government legacy Ada/C/C++ fuzzer, not Ada-first"
        );
    }
}

#[test]
fn docs_site_generator_emits_html_pages_and_metadata() {
    let root = repo_root();
    let output_dir = root.join("target/m19-docs-site-test");
    if output_dir.exists() {
        fs::remove_dir_all(&output_dir).unwrap_or_else(|error| {
            panic!(
                "failed to remove old docs output {}: {error}",
                output_dir.display()
            );
        });
    }

    let status = Command::new(PYTHON)
        .arg("scripts/docs/build-site.py")
        .arg("--out")
        .arg(&output_dir)
        .current_dir(&root)
        .status()
        .expect("failed to run docs site generator");

    assert!(status.success(), "docs site generator failed: {status}");

    let index = read(output_dir.join("index.html"));
    assert!(index.contains("BHF Documentation"));
    for slug in [
        "auto",
        "cli",
        "c-cpp",
        "licensing",
        "architecture",
        "studies",
    ] {
        assert!(index.contains(&format!("href=\"{slug}/\"")), "{slug}");
    }

    let custom = read(output_dir.join("custom-harness/index.html"));
    for expected in [
        "LLVMFuzzerTestOneInput",
        "--output bhf_work/harnesses",
        "AUTO_EXTRA_SOURCES",
        "AUTO_EXTRA_INCLUDES",
        "CXX_STD",
        "--seed-file",
        "bhf_run_one",
        "bhf binary fuzz",
    ] {
        assert!(
            custom.contains(expected),
            "custom-harness page should cover {expected:?}"
        );
    }

    // cli.md links the extension protocol (#228).
    let cli = read(output_dir.join("cli/index.html"));
    assert!(
        cli.contains("href=\"../extensions/\""),
        "cli links the page"
    );

    // No public host serves the site: no CNAME, no canonical links, no
    // sitemap, and robots.txt names none.
    assert!(!output_dir.join("CNAME").exists());
    assert!(!index.contains("rel=\"canonical\""));
    assert!(!output_dir.join("sitemap.xml").exists());
    assert!(!read(output_dir.join("robots.txt")).contains("Sitemap:"));
}

/// A relative link to a Markdown file that does not exist fails the build
/// (#228): it reached the page as literal Markdown.
#[test]
fn the_docs_build_fails_on_a_broken_relative_link() {
    let (scratch, output) = build_with_cli_md_appended(
        "m19-docs-broken-link",
        "\nSee [the missing page](no-such-page.md).\n",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("cli.md -> no-such-page.md"), "{stderr}");
    let _ = fs::remove_dir_all(&scratch);
}

/// A link between the directories of docs/ becomes a route of the site, in
/// both directions, and an image is found from a page in a subdirectory.
#[test]
fn the_docs_site_resolves_links_between_directories() {
    let (scratch, output) = build_stub_site(
        "m19-docs-site-directories",
        &[
            (
                "auto.md",
                "# Auto\n\n[ranking](internals/target-ranking.md#order)\n",
            ),
            (
                "internals/target-ranking.md",
                "# Ranking\n\n## Order\n\n[auto](../auto.md) [services](services.md)\n\n\
                 ![chart](../img/sast-signal.png)\n",
            ),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let auto = read(scratch.join("out/auto/index.html"));
    assert!(auto.contains("href=\"../target-ranking/#order\""), "{auto}");
    let ranking = read(scratch.join("out/target-ranking/index.html"));
    assert!(ranking.contains("href=\"../auto/\""), "{ranking}");
    assert!(ranking.contains("href=\"../services/\""), "{ranking}");
    assert!(ranking.contains("src=\"img/sast-signal.png\""), "{ranking}");
    assert!(scratch
        .join("out/target-ranking/img/sast-signal.png")
        .is_file());
    let _ = fs::remove_dir_all(&scratch);
}

/// Every heading, `#` to `######`, gets the anchor GitHub gives it (#453):
/// the site turned `_` and `.` into `-` and gave `####` headings no anchor,
/// so links that work on GitHub jumped nowhere on the site.
#[test]
fn the_docs_site_gives_every_heading_githubs_anchor() {
    let (scratch, output) = build_stub_site(
        "m19-docs-site-anchors",
        &[(
            "auto.md",
            "# Auto\n\n## Tuning with `<SAN>_OPTIONS`\n\n### `run.json`\n\n\
             #### `stub_execution` (false-clean guard)\n",
        )],
    );
    assert!(output.status.success(), "{output:?}");
    let html = read(scratch.join("out/auto/index.html"));
    for heading in [
        r#"<h2 id="tuning-with-san_options">"#,
        r#"<h3 id="runjson">"#,
        r#"<h4 id="stub_execution-false-clean-guard">"#,
    ] {
        assert!(html.contains(heading), "no {heading} in {html}");
    }
    // `####` is a heading, not a paragraph that starts with hashes.
    assert!(!html.contains("<p>#### "), "an h4 rendered as a paragraph");
    let _ = fs::remove_dir_all(&scratch);
}

/// A link to a heading that does not exist fails the build (#453), on
/// another page or on the same one; GitHub's anchors for the others pass:
/// a repeated heading's `-1`, a code span, an `#####` heading.
#[test]
fn the_docs_build_fails_on_a_link_to_a_missing_heading() {
    let (scratch, output) = build_stub_site(
        "m19-docs-broken-anchor",
        &[
            (
                "cli.md",
                "# CLI\n\nSee [the key](auto.md#no-such-key), [above](#no-such-section), \
                 [usage](auto.md#usage-1), [top](#cli) and [deep](#deep_key-name).\n\n\
                 ##### `deep_key` name\n",
            ),
            ("auto.md", "# Auto\n\n## Usage\n\n## Usage\n"),
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("cli/index.html -> ../auto/#no-such-key (no such heading)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("cli/index.html -> #no-such-section (no such heading)"),
        "{stderr}"
    );
    for good in ["#usage-1", "#cli ", "#deep_key-name"] {
        assert!(!stderr.contains(good), "{good}: {stderr}");
    }
    let _ = fs::remove_dir_all(&scratch);
}

/// Build the site from stub pages, one `# Page` per page of docs/, with
/// `pages` (name, Markdown) in place of their stubs.
fn build_stub_site(name: &str, pages: &[(&str, &str)]) -> (PathBuf, std::process::Output) {
    build_copy_of_docs(name, |source| {
        for page in markdown_pages(source) {
            fs::write(page, "# Page\n").unwrap();
        }
        for (file, text) in pages {
            fs::write(source.join(file), text).unwrap();
        }
    })
}

/// Build the site from a copy of docs/ whose cli.md ends with `extra`.
fn build_with_cli_md_appended(name: &str, extra: &str) -> (PathBuf, std::process::Output) {
    build_copy_of_docs(name, |source| {
        let cli = source.join("cli.md");
        let text = read(&cli) + extra;
        fs::write(&cli, text).unwrap();
    })
}

/// Build the site from a copy of docs/ that `change` was applied to.
fn build_copy_of_docs(name: &str, change: impl FnOnce(&Path)) -> (PathBuf, std::process::Output) {
    let root = repo_root();
    let scratch = root.join("target").join(name);
    let _ = fs::remove_dir_all(&scratch);
    let source = scratch.join("docs");
    copy_docs(&root.join("docs"), &source);
    change(&source);
    let output = Command::new(PYTHON)
        .arg("scripts/docs/build-site.py")
        .arg("--source")
        .arg(&source)
        .arg("--out")
        .arg(scratch.join("out"))
        .current_dir(&root)
        .output()
        .expect("run the docs site generator");
    (scratch, output)
}

/// Copy the documentation, without the planning notes that git ignores.
fn copy_docs(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().flatten() {
        if entry.file_name() == "superpowers" {
            continue;
        }
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_docs(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn markdown_pages(dir: &Path) -> Vec<PathBuf> {
    let mut pages = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            pages.extend(markdown_pages(&path));
        } else if path.extension().is_some_and(|extension| extension == "md") {
            pages.push(path);
        }
    }
    pages
}

fn read(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("failed to read {}: {error}", path.display());
    })
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
