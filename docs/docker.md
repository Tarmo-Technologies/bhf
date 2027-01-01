<!-- SPDX-License-Identifier: Apache-2.0 -->

# Docker

The image has bhf and the compilers and interpreters for all sixteen languages. It also keeps the build and the fuzzed program away from your host.

## Build the image

bhf publishes no image. Build it from a clone:

```sh
git clone https://github.com/Tarmo-Technologies/bhf.git && cd bhf
docker build -t bhf:local .
```

It takes about 4 GB. The build works on x86-64 and ARM64, and makes an image for the machine it runs on.

### Make a smaller image

Name the languages you fuzz:

```sh
docker build --build-arg BHF_LANGUAGES=c,cpp,python -t bhf:small .
```

AFL++ is included unless you add `--build-arg BHF_ENGINES=builtin`. A small image still finds code in every language, and lists what it has no compiler for as skipped.

`--languages java,python` on `bhf auto` is a different choice. It limits one run and changes nothing in the image.

## Run it

Mount your source and a volume for the results:

```sh
docker run --rm --shm-size=2g --cap-add=SYS_PTRACE \
  -v "$PWD":/src:ro -v bhf_work:/work \
  bhf:local auto /src --work-dir /work/run --per-target-time 60
```

What follows the image name is a `bhf` command line. To look around inside, use `bash` there instead.

In Windows PowerShell, write `"${PWD}:/src:ro"` and put the command on one line. The container fuzzes with Linux compilers on every host, so code that needs the Windows API or MSVC needs [bhf on Windows](windows.md).

## Read the results

The results are in the volume. Show the overview:

```sh
docker run --rm -v bhf_work:/work bhf:local bash -c 'cat /work/run/results/INDEX.md'
```

Copy them to the current directory:

```sh
docker run --rm -v bhf_work:/work bhf:local \
  bash -c 'tar -C /work/run -cf - results' | tar -xf -
```

Replay a finding in the same image, with the source mounted at the same place:

```sh
docker run --rm --shm-size=2g --cap-add=SYS_PTRACE \
  -v "$PWD":/src:ro -v bhf_work:/work \
  bhf:local replay /work/run/results/findings/<id>
```

## Projects that need their own build

Rust and C# projects, Maven and Gradle projects, and C or C++ projects whose flags come from a build need `--run-untrusted`. It runs the project's own build scripts, so cut off the network when you do not trust them.

The build sees only what you staged. This example downloads a Maven project's dependencies into the work volume, and then fuzzes without a network:

```sh
cp -r path/to/project copy && chmod -R a+rwX copy

docker run --rm -v "$PWD/copy":/src -v bhf_work:/work \
  -e MAVEN_OPTS=-Dmaven.repo.local=/work/cache/maven \
  bhf:local bash -c 'cd /src && mvn compile dependency:build-classpath'

docker run --rm --network none --shm-size=2g --cap-add=SYS_PTRACE \
  -v "$PWD/copy":/src -v bhf_work:/work \
  -e MAVEN_OPTS=-Dmaven.repo.local=/work/cache/maven \
  bhf:local auto /src --work-dir /work/run --run-untrusted
```

Maven writes into the project, so mount a writable copy of it. The other languages are staged in the same way:

| Language | Stage |
|---|---|
| Rust | Run `cargo fetch` with `CARGO_HOME=/work/cache/cargo`, and set the same variable for bhf |
| Go | The `vendor/` directory of the project, or a filled `GOMODCACHE` |
| C# | The project's packages, in the directory that `NUGET_PACKAGES` names. SharpFuzz is in the image. |
| JavaScript, TypeScript | The project's `node_modules` |
| Java with Gradle | A filled Gradle cache. Gradle is not in the image, so add it. |

## Permissions

| Option | Why |
|---|---|
| `--shm-size=2g` | Coverage maps and inputs are in shared memory, and Docker gives 64 MB |
| `--cap-add=SYS_PTRACE` | LeakSanitizer stops the process to look for leaks. Some hosts refuse that without it. |

Nothing else is needed. bhf runs as the user `fuzzer` with UID 10001. A host directory that you mount at `/work` in place of a volume must be writable for that UID.

For code you do not trust, take away what is left:

```sh
docker run --rm --network none --read-only \
  --tmpfs /tmp:rw,exec,nosuid,size=1g --shm-size=2g \
  --memory=4g --pids-limit=512 \
  --cap-drop=ALL --cap-add=SYS_PTRACE --security-opt no-new-privileges:true \
  -v "$PWD":/src:ro -v bhf_work:/work \
  bhf:local auto /src --work-dir /work/run --jobs 1
```

`/tmp` needs `exec`, because bhf runs programs that it builds there.

## Memory

bhf respects `--memory`. Each target that runs at the same time can use `--rss-limit-mb`, so allow that much times `--jobs`, and some more for the compilers. In a small container use `--jobs 1`.

## Docker Compose

The Compose file has the options above:

```sh
docker compose -f docker/compose.yaml build bhf
docker compose -f docker/compose.yaml run --rm -v "$PWD":/src:ro \
  bhf auto /src --work-dir /work/run
```

Add `-f docker/compose.hardened.yaml` after the first file for the locked-down settings. Compose keeps the results in its own volume, `docker_bhf_work`.

## Hosts without a network

Build the image on a connected host and carry it over:

```sh
docker save bhf:local | gzip > bhf-image.tar.gz
docker load < bhf-image.tar.gz
```

[Hosts without a network](offline.md) has a signed package with both the image and the native install.

## Troubleshooting

| You see | Do this |
|---|---|
| `LeakSanitizer has encountered a fatal error` | Add `--cap-add=SYS_PTRACE` |
| `/dev/shm` is full, or harnesses restart again and again | Raise `--shm-size` |
| Killed, or out of memory | Lower `--jobs` and `--rss-limit-mb`, or raise `--memory` |
| `Permission denied` for the work directory | Use a volume, or make the host directory writable for UID 10001 |
| Targets of a language are skipped | Build the image with that language |
| `consent_required` | Add `--run-untrusted` |
| MemorySanitizer stops with `ADDR_NO_RANDOMIZE` | Run `sudo sysctl vm.mmap_rnd_bits=28` on the host |

## Licensing and redistribution

bhf is Apache-2.0. The image also has programs under the GPL and other licenses, which bhf runs as separate processes. If you pass the image on, their terms apply to you. The notices are in `/usr/share/bhf/licenses` in the image. `fetch-sources.sh` there downloads the matching source packages when you run it as root on Ubuntu 24.04. See [Licensing](licensing.md).
