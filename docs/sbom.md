<!-- SPDX-License-Identifier: Apache-2.0 -->

# SBOM and known vulnerabilities

```sh
bhf sbom path/to/src --work-dir bhf_work
```

This lists the components of a source tree in `bhf_work/results/sbom/`. It reads manifests, lock files and source, and uses no network.

To match the components against known CVEs, [build a database](#build-an-advisory-database) and pass it:

```sh
bhf sbom path/to/src --vuln-db cve-db.json --work-dir bhf_work
```

Each match is also a finding in `bhf_work/results/INDEX.md`. To leave `results/` alone, write elsewhere with `--out report-dir`.

## Files

| File | `--emit` name | Contents |
|---|---|---|
| `cyclonedx.json` | `cyclonedx` | CycloneDX, with licenses and hashes where a manifest has them |
| `sbom.json` | `sbom` | bhf's own format, with the evidence for each component |
| `vulnerabilities.json` | `vulnerabilities` | The matches, and the database they came from |
| `openvex.json` | `openvex` | OpenVEX statements |
| `vex-review.json` | `vex-review` | The matches that someone must review |
| `sbom.csv`, `vulnerabilities.csv` | `csv` | One row per component, and one per match |
| `sbom.spdx.json` | `spdx-json` | SPDX 2.3, written only when you ask for it |

`--emit` picks some of them, such as `--emit cyclonedx,csv`. `--emit cyclonedx-vex` adds the VEX analysis to `cyclonedx.json`.

## What counts as a component

bhf reads the package files of Cargo, npm, Yarn, pnpm, PyPI, Go, Maven, Gradle, NuGet, RubyGems, Composer, CPAN, Conan, vcpkg and Alire. It also reads the dependencies that CMake and Meson files declare, the jars in the tree, the C and C++ libraries that the code includes, and the Ada units that it `with`s.

A dependency without a pinned version is listed without one. It can match only an advisory that affects every version, so keep the lock files in the tree you scan.

Limit the scan with `--ecosystems cargo,npm`. Add what you ship as a binary with an inventory from `bhf binary scan`:

```sh
bhf binary scan path/to/firmware.elf --out bhf_work/binary
bhf sbom path/to/src --binary-inventory bhf_work/binary/binary-inventory.json --work-dir bhf_work
```

### Mark what fuzzing reached

```sh
bhf auto path/to/src --sbom --work-dir bhf_work
```

The files go to `bhf_work/sbom/`, and components that a harness ran are marked. For an earlier campaign, pass its `bhf_work/auto/run.json` to `bhf sbom` with `--run-json`.

## Build an advisory database

Use OSV records for language packages. Download and unpack an ecosystem export, then:

```sh
bhf pack import-osv osv/ --out cve-db.json
```

C and C++ libraries are usually identified by CPE. Use NVD CVE JSON 2.0 feeds for those:

```sh
bhf pack import-nvd nvd/ --out cve-db.json
```

Both commands take files and directories, and write one database. They skip malformed records and count them in the summary.

`--vuln-db` takes one file. Run `bhf sbom` once for each database, with a different `--out`.

### Write records yourself

```json
{
  "vulnerabilities": [
    {
      "id": "CVE-2026-0001",
      "package": { "ecosystem": "conan", "name": "libfoo" },
      "affected_ranges": [{ "start_including": "1.2.0", "end_excluding": "1.4.3" }],
      "severity": "high"
    }
  ]
}
```

| Field | Value |
|---|---|
| `id` | Required |
| `package` | `ecosystem` and `name`, a `purl`, or a `cpe` |
| `affected_versions` | A list of exact versions. `"*"` is every version |
| `affected_ranges` | Objects with `start_including`, `start_excluding`, `end_including` and `end_excluding`, each optional |
| `severity` | `critical`, `high`, `medium`, `low`, `none` or `unknown` |
| `aliases`, `summary`, `kev`, `cvss`, `cwe`, `references` | Optional, copied into the reports |

One malformed record here fails the whole run.

## Review the matches

A match says that a vulnerable version is present. It does not say that your product is affected. So every match is `under_investigation` in OpenVEX and `in_triage` in CycloneDX, whatever the fuzzer reached. bhf never writes `not_affected` or `fixed`.

`vex-review.json` is the work list. It has one entry for each advisory and component, with the evidence and the next step. Make your decisions in your own VEX process, since bhf cannot import them.

An empty list means that nothing in this database matched. It is no proof that the tree has no vulnerabilities.

## Gate a build

```sh
bhf sbom . --vuln-db cve-db.json --fail-on high --out sbom-report
```

| Option | Fails when |
|---|---|
| `--fail-on high` | A match has this severity or a higher one |
| `--policy policy.json` | As `--fail-on`, with the severity from `ci.fail_on_vulnerability_severity` in the file |
| `--fail-on-unreviewed` | There is any match, since none is reviewed when bhf writes it |

All three need `--vuln-db`.

| Exit code | Meaning |
|---|---|
| 0 | The files were written and no gate failed |
| 1 | A gate failed, or the run did |
| 2 | Wrong arguments, such as `--fail-on` without a database |

The files are still written when a gate fails. After any other error, the directory may hold files of an earlier run, so give each run its own.
