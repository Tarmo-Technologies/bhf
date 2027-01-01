#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

PREFIX="/opt/bhf"
BIN_DIR="/usr/local/bin"
NON_INTERACTIVE=0
DRY_RUN=0
NO_SYSTEM_PACKAGES=0
PACKAGE_MANAGER="auto"
NO_RUSTUP=0
NO_CONTENT=0
TRUST_POLICY=""
ALLOW_LEGACY_INTEGRITY_ONLY=0
NO_SYMLINK=0
NO_SMOKE=0
INSTALL_SEEDS=0
SMOKE_WORK_DIR=""
LANGUAGES=""
LANGUAGES_SET=0
TARGETS=""
FUZZERS=""
EXTRAS=""

source "$(dirname "${BASH_SOURCE[0]}")/language-selection.sh"
DEFAULT_LANGUAGES="$BHF_ALL_LANGUAGES"
DEFAULT_TARGETS="native"
DEFAULT_FUZZERS="builtin"
DEFAULT_EXTRAS="build-recovery,archives"

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Install or update a binary-only BHF distribution. The binaries, the harness
runtimes and the documentation (README.md, RUN-BHF.md, docs/) go to --prefix.

On a TTY the interactive installer shows a whiptail (or dialog) boxed "popup"
checklist — Up/Down move, Space toggles, Enter accepts, Esc/Cancel aborts. If
neither whiptail nor dialog is installed (or BHF_INSTALL_NO_GUI is set) it
uses a built-in arrow-key checklist; minimal terminals use a numbered
multi-select. Pass --non-interactive to skip all prompts and use
--languages/--targets/--fuzzers.

Options:
  --prefix DIR            Install prefix (default: /opt/bhf)
  --bin-dir DIR           Directory for bhf symlinks (default: /usr/local/bin)
  --non-interactive       Do not prompt; use selected or default profiles
  --languages LIST        Comma list: c,cpp,rust,java,python,perl,go,ada,cobol,
                          fortran,csharp,javascript,typescript,ruby,lua,php,all
                          (default: all sixteen languages)
  --targets LIST          Comma list: native,windows,aarch64,all,none
  --fuzzers LIST          Comma list: builtin,afl,all,none
  --extras LIST           Comma list: build-recovery,sandbox,archives,all,none
  --install-seeds         Extract bundled seed corpus into <prefix>/corpora/seeds
  --package-manager NAME  System package manager: auto, apt-get, dnf, yum, none
                          (default: auto)
  --no-system-packages    Skip system package installation
  --no-apt                Compatibility alias for --no-system-packages
  --no-rustup             Skip rustup installation and nightly toolchain setup
  --trust-policy FILE     Operator-supplied external policy with trusted public keys;
                          required for authenticated content installation
  --allow-legacy-integrity-only  Explicitly allow unauthenticated checksum-only packs
  --no-content            Skip content pack verify/install entirely
  --no-symlink            Do not create bhf symlinks in --bin-dir
  --no-smoke              Skip the pre-activation bhf auto smoke test
  --smoke-work-dir DIR    Work directory for the pre-activation smoke test
  --dry-run               Print commands without executing them
  -h, --help              Show this help
EOF
}

die() {
  printf 'install.sh: %s\n' "$*" >&2
  exit 1
}
warn() {
  printf 'install.sh: warning: %s\n' "$*" >&2
}

normalize_list() {
  local value="${1:-}"
  value="${value// /}"
  printf '%s' "$value" | tr '[:upper:]' '[:lower:]'
}

contains_item() {
  local list
  local item
  list=",$(normalize_list "$1"),"
  item="$(normalize_list "$2")"
  [[ "$list" == *",$item,"* ]]
}

quote_cmd() {
  local first=1
  local arg
  for arg in "$@"; do
    if [[ "$first" -eq 0 ]]; then
      printf ' '
    fi
    printf '%q' "$arg"
    first=0
  done
  printf '\n'
}

run() {
  printf '+ '
  quote_cmd "$@"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

run_with_optional_prefix() {
  local prefix=$1
  shift
  if [[ -n "$prefix" ]]; then
    run "$prefix" "$@"
  else
    run "$@"
  fi
}

capture_with_optional_prefix() {
  local prefix=$1
  shift
  local -a command=("$@")
  if [[ -n "$prefix" ]]; then
    command=("$prefix" "$@")
  fi
  printf '+ ' >&2
  quote_cmd "${command[@]}" >&2
  "${command[@]}"
}

path_writable_for_create() {
  local path="$1"
  local parent
  if [[ -e "$path" ]]; then
    [[ -w "$path" && -x "$path" ]]
    return
  fi
  parent="$(dirname "$path")"
  while [[ ! -e "$parent" && "$parent" != "/" ]]; do
    parent="$(dirname "$parent")"
  done
  [[ -d "$parent" && -w "$parent" && -x "$parent" ]]
}

sudo_prefix_for_path() {
  local path="$1"
  if [[ "${EUID:-$(id -u)}" -eq 0 ]] || path_writable_for_create "$path"; then
    return 0
  fi
  printf 'sudo'
}

add_unique() {
  local array_name=$1
  shift
  local item existing
  for item in "$@"; do
    [[ -n "$item" ]] || continue
    case "$array_name" in
      APT_PACKAGES)
        for existing in "${APT_PACKAGES[@]:-}"; do
          [[ "$existing" == "$item" ]] && continue 2
        done
        APT_PACKAGES+=("$item")
        ;;
      RPM_PACKAGES)
        for existing in "${RPM_PACKAGES[@]:-}"; do
          [[ "$existing" == "$item" ]] && continue 2
        done
        RPM_PACKAGES+=("$item")
        ;;
      AVAILABLE_RPM_PACKAGES)
        for existing in "${AVAILABLE_RPM_PACKAGES[@]:-}"; do
          [[ "$existing" == "$item" ]] && continue 2
        done
        AVAILABLE_RPM_PACKAGES+=("$item")
        ;;
      *)
        die "internal error: unsupported package array '$array_name'"
        ;;
    esac
  done
}

expand_selection() {
  local selection
  selection="$(normalize_list "$1")"
  shift
  local all_items=("$@")
  local out=()
  local raw item allowed

  if [[ -z "$selection" || "$selection" == "none" ]]; then
    printf '%s' ""
    return 0
  fi
  if [[ "$selection" == "all" ]]; then
    (IFS=,; printf '%s' "${all_items[*]}")
    return 0
  fi

  IFS=',' read -r -a raw <<<"$selection"
  for item in "${raw[@]}"; do
    [[ -n "$item" ]] || continue
    for allowed in "${all_items[@]}"; do
      if [[ "$item" == "$allowed" ]]; then
        out+=("$item")
        continue 2
      fi
    done
    die "unknown selection '$item' (expected one of: ${all_items[*]}, all, none)"
  done
  (IFS=,; printf '%s' "${out[*]}")
}

terminal_checklist_render() {
  local title="$1"
  local cursor="$2"
  # Bash uses dynamic scoping for local variables, so these arrays resolve to
  # terminal_checklist's locals. Avoid namerefs (`local -n`), which require
  # Bash 4.3 and are unavailable on RHEL 7's Bash 4.2.
  local count="${#tags[@]}"
  local i marker checked

  printf '\033[H\033[J' >&2
  printf '%s\n' "$title" >&2
  printf 'Use Up/Down to move, Space to toggle options, Enter to accept OK or Cancel.\n\n' >&2

  for ((i = 0; i < count; i++)); do
    marker=" "
    if [[ "$cursor" -eq "$i" ]]; then
      marker=">"
    fi
    checked=" "
    if [[ "${states[$i]}" == "on" ]]; then
      checked="x"
    fi
    printf '%s [%s] %-14s %s\n' "$marker" "$checked" "${tags[$i]}" "${descs[$i]}" >&2
  done

  printf '\n' >&2
  marker=" "
  if [[ "$cursor" -eq "$count" ]]; then
    marker=">"
  fi
  printf '%s [ OK ]       Continue with the selected items\n' "$marker" >&2
  marker=" "
  if [[ "$cursor" -eq $((count + 1)) ]]; then
    marker=">"
  fi
  printf '%s [ Cancel ]   Abort installation\n' "$marker" >&2
}

terminal_checklist_emit() {
  local selected=()
  local i
  for ((i = 0; i < ${#tags[@]}; i++)); do
    if [[ "${states[$i]}" == "on" ]]; then
      selected+=("${tags[$i]}")
    fi
  done
  (IFS=,; printf '%s' "${selected[*]}")
}

terminal_checklist() {
  local title="$1"
  local defaults="$2"
  shift 2
  local choices=("$@")
  local tags=()
  local descs=()
  local states=()
  local row tag desc state
  local cursor=0
  local key rest
  local choice_count max_cursor

  for row in "${choices[@]}"; do
    IFS='|' read -r tag desc state <<<"$row"
    if contains_item "$defaults" "$tag"; then
      state="on"
    fi
    tags+=("$tag")
    descs+=("$desc")
    states+=("$state")
  done

  choice_count="${#tags[@]}"
  max_cursor=$((choice_count + 1))

  while true; do
    terminal_checklist_render "$title" "$cursor"
    IFS= read -rsn1 key || key=""
    case "$key" in
      $'\033')
        rest=""
        IFS= read -rsn2 -t 0.1 rest || true
        case "$rest" in
          "[A")
            if (( cursor == 0 )); then
              cursor="$max_cursor"
            else
              cursor=$((cursor - 1))
            fi
            ;;
          "[B")
            if (( cursor == max_cursor )); then
              cursor=0
            else
              cursor=$((cursor + 1))
            fi
            ;;
        esac
        ;;
      $'\t')
        if (( cursor < choice_count )); then
          cursor="$choice_count"
        elif (( cursor == choice_count )); then
          cursor=$((choice_count + 1))
        else
          cursor="$choice_count"
        fi
        ;;
      " ")
        if (( cursor < choice_count )); then
          if [[ "${states[cursor]}" == "on" ]]; then
            states[cursor]="off"
          else
            states[cursor]="on"
          fi
        elif (( cursor == choice_count )); then
          printf '\033[H\033[J' >&2
          terminal_checklist_emit
          return 0
        else
          printf '\033[H\033[J' >&2
          printf 'Install cancelled.\n' >&2
          return 130
        fi
        ;;
      "")
        printf '\033[H\033[J' >&2
        if (( cursor == choice_count + 1 )); then
          printf 'Install cancelled.\n' >&2
          return 130
        fi
        terminal_checklist_emit
        return 0
        ;;
    esac
  done
}

fallback_checklist() {
  local title="$1"
  local defaults="$2"
  shift 2
  local choices=("$@")
  local row tag desc answer
  local -a tags=()

  printf '\n%s\n' "$title" >&2
  local index=1
  for row in "${choices[@]}"; do
    IFS='|' read -r tag desc _ <<<"$row"
    tags+=("$tag")
    if contains_item "$defaults" "$tag"; then
      printf '  %d. [%s] %s\n' "$index" "x" "$desc" >&2
    else
      printf '  %d. [%s] %s\n' "$index" " " "$desc" >&2
    fi
    index=$((index + 1))
  done
  printf 'Select numbers/tags separated by commas, or all/none. Enter keeps defaults: ' >&2
  read -r answer || true
  answer="$(normalize_list "$answer")"
  if [[ -z "$answer" ]]; then
    printf '%s' "$defaults"
    return 0
  fi
  if [[ "$answer" == "all" ]]; then
    (IFS=,; printf '%s' "${tags[*]}")
    return 0
  fi
  if [[ "$answer" == "none" ]]; then
    printf '%s' ""
    return 0
  fi

  local -a picked=()
  local part selected
  IFS=',' read -r -a selected <<<"$answer"
  for part in "${selected[@]}"; do
    [[ -n "$part" ]] || continue
    if [[ "$part" =~ ^[0-9]+$ ]]; then
      if (( part < 1 || part > ${#tags[@]} )); then
        die "selection '$part' is out of range"
      fi
      picked+=("${tags[$((part - 1))]}")
    else
      picked+=("$part")
    fi
  done
  (IFS=,; printf '%s' "${picked[*]}")
}

# Boxed "popup" checklist via whiptail (or dialog), which works in more
# terminals (SSH, tmux, serial or disconnected consoles) than the hand-rolled
# escape-sequence checklist below. Same interface
# as ask_checklist: prints the selected tags as a comma list on stdout. Returns
# 130 if the user cancels, or 2 (no output) when neither tool is installed so the
# caller can fall back.
gui_checklist() {
  local title="$1"
  local defaults="$2"
  shift 2
  # Escape hatch: force the built-in arrow-key checklist (skip whiptail/dialog).
  # Useful on a minimal/CI terminal where the boxed popup misbehaves, and lets the
  # test suite drive the deterministic fallback.
  if [[ -n "${BHF_INSTALL_NO_GUI:-}" ]]; then
    return 2
  fi
  local tool
  if command -v whiptail >/dev/null 2>&1; then
    tool="whiptail"
  elif command -v dialog >/dev/null 2>&1; then
    tool="dialog"
  else
    return 2
  fi

  local -a items=()
  local row tag desc state onoff count=0
  for row in "$@"; do
    IFS='|' read -r tag desc state <<<"$row"
    onoff="off"
    if [[ "$state" == "on" ]] || contains_item "$defaults" "$tag"; then
      onoff="on"
    fi
    items+=("$tag" "$desc" "$onoff")
    count=$((count + 1))
  done

  local listh="$count"
  (( listh > 12 )) && listh=12
  local height=$((listh + 8))
  local width=78

  # whiptail/dialog draw the UI on the terminal and write the result to fd 2;
  # the 3>&1 1>&2 2>&3 dance captures that result into `out` while the box still
  # renders. --separate-output yields one selected tag per line.
  local out rc=0
  out="$(
    "$tool" --title "$title" --separate-output \
      --checklist "Up/Down move · Space toggles · Enter accepts · Esc/Cancel aborts" \
      "$height" "$width" "$listh" "${items[@]}" \
      3>&1 1>&2 2>&3
  )" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    printf 'Install cancelled.\n' >&2
    return 130
  fi

  local -a picked=()
  local line
  while IFS= read -r line; do
    [[ -n "$line" ]] && picked+=("$line")
  done <<<"$out"
  (IFS=,; printf '%s' "${picked[*]}")
}

ask_checklist() {
  local title="$1"
  local defaults="$2"
  shift 2
  if [[ -t 0 && -t 2 ]]; then
    # Preferred: the whiptail/dialog boxed popup (reliable across terminals).
    local gui rc=0
    gui="$(gui_checklist "$title" "$defaults" "$@")" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
      printf '%s' "$gui"
      return 0
    elif [[ "$rc" -eq 130 ]]; then
      exit 130
    fi
    # rc == 2: neither whiptail nor dialog present. Fall back to the built-in
    # arrow-key checklist (needs a capable TERM), else numbered prompts.
    if [[ "${TERM:-dumb}" != "dumb" ]]; then
      terminal_checklist "$title" "$defaults" "$@"
    else
      fallback_checklist "$title" "$defaults" "$@"
    fi
  else
    fallback_checklist "$title" "$defaults" "$@"
  fi
}

resolve_bundle_root() {
  local script_dir="$1"
  if [[ -f "$script_dir/tool/bhf" ]]; then
    printf '%s' "$script_dir"
    return 0
  fi
  if [[ -f "$PWD/tool/bhf" ]]; then
    printf '%s' "$PWD"
    return 0
  fi
  die "could not find distribution root; expected tool/bhf beside install.sh or in the current directory"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      [[ $# -ge 2 ]] || die "--prefix requires a directory"
      PREFIX="$2"
      shift 2
      ;;
    --bin-dir)
      [[ $# -ge 2 ]] || die "--bin-dir requires a directory"
      BIN_DIR="$2"
      shift 2
      ;;
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --languages)
      [[ $# -ge 2 ]] || die "--languages requires a list"
      [[ "$LANGUAGES_SET" == 0 ]] || die "duplicate --languages"
      LANGUAGES="$(bhf_resolve_languages "$2")" || exit 2
      LANGUAGES_SET=1
      shift 2
      ;;
    --targets)
      [[ $# -ge 2 ]] || die "--targets requires a list"
      TARGETS="$2"
      shift 2
      ;;
    --fuzzers)
      [[ $# -ge 2 ]] || die "--fuzzers requires a list"
      FUZZERS="$2"
      shift 2
      ;;
    --extras)
      [[ $# -ge 2 ]] || die "--extras requires a list"
      EXTRAS="$2"
      shift 2
      ;;
    --install-seeds)
      INSTALL_SEEDS=1
      shift
      ;;
    --package-manager)
      [[ $# -ge 2 ]] || die "--package-manager requires a name"
      PACKAGE_MANAGER="$(normalize_list "$2")"
      shift 2
      ;;
    --no-system-packages|--no-apt)
      NO_SYSTEM_PACKAGES=1
      shift
      ;;
    --no-rustup)
      NO_RUSTUP=1
      shift
      ;;
    --no-content)
      NO_CONTENT=1
      shift
      ;;
    --trust-policy)
      [[ $# -ge 2 ]] || die "--trust-policy requires a file"
      TRUST_POLICY="$2"
      shift 2
      ;;
    --allow-legacy-integrity-only)
      ALLOW_LEGACY_INTEGRITY_ONLY=1
      shift
      ;;
    --no-symlink)
      NO_SYMLINK=1
      shift
      ;;
    --no-smoke)
      NO_SMOKE=1
      shift
      ;;
    --smoke-work-dir)
      [[ $# -ge 2 ]] || die "--smoke-work-dir requires a directory"
      SMOKE_WORK_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option '$1'"
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BUNDLE_ROOT="$(resolve_bundle_root "$SCRIPT_DIR")"
TOOL_DIR="$BUNDLE_ROOT/tool"
CONTENT_ROOT="$BUNDLE_ROOT/content"
PACK_ROOT="$CONTENT_ROOT/packs/current"
PACK_MANIFEST="$PACK_ROOT/update-pack.json"
SMOKE_ROOT="$BUNDLE_ROOT/smoke/c"

[[ -z "$TRUST_POLICY" || "$ALLOW_LEGACY_INTEGRITY_ONLY" -eq 0 ]] \
  || die "--trust-policy and --allow-legacy-integrity-only are mutually exclusive"
if [[ "$NO_CONTENT" -eq 1 && ( -n "$TRUST_POLICY" || "$ALLOW_LEGACY_INTEGRITY_ONLY" -eq 1 ) ]]; then
  die "--no-content cannot be combined with content authentication or legacy-content options"
fi
if [[ "$NO_CONTENT" -eq 0 ]]; then
  [[ -f "$PACK_MANIFEST" ]] || die "missing content pack manifest: $PACK_MANIFEST (use --no-content to skip)"
  [[ -n "$TRUST_POLICY" || "$ALLOW_LEGACY_INTEGRITY_ONLY" -eq 1 ]] \
    || die "content install requires --trust-policy FILE or explicit --allow-legacy-integrity-only"
fi
if [[ -n "$TRUST_POLICY" ]]; then
  [[ -f "$TRUST_POLICY" ]] || die "trust policy file not found: $TRUST_POLICY"
  command -v readlink >/dev/null 2>&1 || die "readlink is required to validate --trust-policy"
  TRUST_POLICY_CANONICAL="$(readlink -f -- "$TRUST_POLICY")"
  case "$TRUST_POLICY_CANONICAL" in
    "$BUNDLE_ROOT"|"$BUNDLE_ROOT"/*) die "--trust-policy must be supplied outside the distribution bundle" ;;
  esac
fi

while [[ "$PREFIX" == */ && "$PREFIX" != "/" ]]; do
  PREFIX="${PREFIX%/}"
done

# The prefix is replaced as a whole during updates. Refuse ambiguous paths and
# broad roots before any package-manager or installation side effect.
case "$PREFIX" in
  /*) ;;
  *) die "--prefix must be an absolute directory" ;;
esac
command -v readlink >/dev/null 2>&1 || die "readlink is required to validate --prefix"
PREFIX_CANONICAL="$(readlink -m -- "$PREFIX")"
if [[ "$PREFIX" =~ (^|/)\.\.?(/|$) ]] \
  || [[ -L "$PREFIX" ]] \
  || [[ "$PREFIX_CANONICAL" == "$(readlink -f -- "$HOME")" ]] \
  || [[ "$PREFIX_CANONICAL" == "$(readlink -f -- "$PWD")" ]] \
  || [[ "$PREFIX_CANONICAL" == "$(readlink -f -- "$BUNDLE_ROOT")" ]]; then
  die "unsafe install prefix: $PREFIX"
fi
case "$PREFIX_CANONICAL" in
  /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/run|/sbin|/sys|/tmp|/usr|/var)
    die "unsafe install prefix: $PREFIX" ;;
esac

# Authenticate content before any package-manager or prefix side effect. The
# bundle's own policy is not a trust anchor; only an external operator policy is.
if [[ "$NO_CONTENT" -eq 0 ]]; then
  [[ -f "$TOOL_DIR/bhf" ]] || die "missing BHF binary: $TOOL_DIR/bhf"
  PACK_VERIFY=("$TOOL_DIR/bhf" pack verify "$PACK_MANIFEST" --root "$PACK_ROOT")
  if [[ -n "$TRUST_POLICY" ]]; then
    PACK_VERIFY+=(--policy "$TRUST_POLICY" --require-authenticated)
  fi
  run "${PACK_VERIFY[@]}"
fi

if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
  LANGUAGES="${LANGUAGES:-$DEFAULT_LANGUAGES}"
  TARGETS="${TARGETS:-$DEFAULT_TARGETS}"
  FUZZERS="${FUZZERS:-$DEFAULT_FUZZERS}"
  EXTRAS="${EXTRAS:-$DEFAULT_EXTRAS}"
  LANGUAGES="$(ask_checklist "Languages to support" "$LANGUAGES" \
    "c|C harnesses with clang + built-in engine|on" \
    "cpp|C++ harnesses with clang++ + built-in engine|on" \
    "rust|Rust harnesses with nightly sanitizers|on" \
    "java|Java harnesses and coverage agent|on" \
    "python|Python harnesses and coverage driver|on" \
    "perl|Perl harnesses and coverage driver|on" \
    "go|Go harnesses with atomic coverage|on" \
    "ada|Ada harnesses with GNAT/GPRbuild|on" \
    "cobol|COBOL harnesses with GnuCOBOL|on" \
    "fortran|Fortran harnesses with gfortran|on" \
    "csharp|C# harnesses with .NET + SharpFuzz|on" \
    "javascript|JavaScript harnesses with Node.js|on" \
    "typescript|TypeScript with Node.js + esbuild|on" \
    "ruby|Ruby harnesses and coverage driver|on" \
    "lua|Lua harnesses and coverage driver|on" \
    "php|PHP harnesses and coverage driver|on")"
  TARGETS="$(ask_checklist "Compile targets to support" "$TARGETS" \
    "native|Native Linux target|on" \
    "windows|Windows cross target and Wine smoke execution|off" \
    "aarch64|AArch64 cross target and qemu-user execution|off")"
  FUZZERS="$(ask_checklist "Fuzzers to install" "$FUZZERS" \
    "builtin|BHF built-in coverage-guided fork-server engine|on" \
    "afl|AFL++ for native C/C++ targets|off")"
  EXTRAS="$(ask_checklist "Additional tooling" "$EXTRAS" \
    "build-recovery|Build recovery tools: cmake, ninja, autotools, meson|on" \
    "sandbox|Sandbox helpers: bubblewrap and firejail|off" \
    "archives|Archive utilities: zip, unzip, xz, zstd|on")"
else
  LANGUAGES="${LANGUAGES:-$DEFAULT_LANGUAGES}"
  TARGETS="${TARGETS:-$DEFAULT_TARGETS}"
  FUZZERS="${FUZZERS:-$DEFAULT_FUZZERS}"
  EXTRAS="${EXTRAS:-$DEFAULT_EXTRAS}"
fi

LANGUAGES="$(bhf_resolve_languages "$LANGUAGES")"
TARGETS="$(expand_selection "$TARGETS" native windows aarch64)"
FUZZERS="$(expand_selection "$FUZZERS" builtin afl)"
EXTRAS="$(expand_selection "$EXTRAS" build-recovery sandbox archives)"

printf 'BHF distribution install\n'
printf '  bundle:    %s\n' "$BUNDLE_ROOT"
printf '  prefix:    %s\n' "$PREFIX"
printf '  languages: %s\n' "${LANGUAGES:-none}"
printf '  targets:   %s\n' "${TARGETS:-none}"
printf '  fuzzers:   %s\n' "${FUZZERS:-none}"
printf '  extras:    %s\n' "${EXTRAS:-none}"

detect_package_manager() {
  local requested="$1"
  local os_id=""
  local os_like=""

  case "$requested" in
    apt|apt-get) printf 'apt-get'; return 0 ;;
    dnf|yum|none) printf '%s' "$requested"; return 0 ;;
    auto) ;;
    *) die "unknown package manager '$requested' (expected: auto, apt-get, dnf, yum, none)" ;;
  esac

  if [[ -r /etc/os-release ]]; then
    # os-release is a shell-compatible file supplied by the operating system.
    # shellcheck disable=SC1091
    os_id="$(. /etc/os-release; printf '%s' "${ID:-}")"
    # shellcheck disable=SC1091
    os_like="$(. /etc/os-release; printf '%s' "${ID_LIKE:-}")"
  fi
  case " $os_id $os_like " in
    *rhel*|*fedora*|*centos*|*rocky*|*almalinux*)
      if command -v dnf >/dev/null 2>&1; then
        printf 'dnf'
      elif command -v yum >/dev/null 2>&1; then
        printf 'yum'
      else
        printf 'none'
      fi
      return 0
      ;;
    *debian*|*ubuntu*)
      command -v apt-get >/dev/null 2>&1 && printf 'apt-get' || printf 'none'
      return 0
      ;;
  esac

  if command -v dnf >/dev/null 2>&1; then
    printf 'dnf'
  elif command -v yum >/dev/null 2>&1; then
    printf 'yum'
  elif command -v apt-get >/dev/null 2>&1; then
    printf 'apt-get'
  else
    printf 'none'
  fi
}

APT_PACKAGES=()
RPM_PACKAGES=()
add_unique APT_PACKAGES ca-certificates curl
add_unique RPM_PACKAGES ca-certificates curl

if [[ "$NO_SMOKE" -eq 0 ]]; then
  add_unique APT_PACKAGES make clang llvm
  add_unique RPM_PACKAGES make clang llvm
fi
while IFS= read -r package; do [[ -z "$package" ]] || add_unique APT_PACKAGES "$package"; done < <(bhf_language_packages apt "$LANGUAGES")
while IFS= read -r package; do [[ -z "$package" ]] || add_unique RPM_PACKAGES "$package"; done < <(bhf_language_packages rpm "$LANGUAGES")
if contains_item "$LANGUAGES" c || contains_item "$LANGUAGES" cpp || contains_item "$LANGUAGES" rust; then
  RPM_PLATFORM_VERSION="$(awk -F= '$1 == "VERSION_ID" { gsub(/\"/, "", $2); print $2; exit }' /etc/os-release 2>/dev/null)"
  if [[ "$RPM_PLATFORM_VERSION" == 7 || "$RPM_PLATFORM_VERSION" == 7.* ]]; then
    add_unique RPM_PACKAGES llvm-toolset-7.0-clang llvm-toolset-7.0-compiler-rt
  fi
fi
if contains_item "$TARGETS" windows; then
  add_unique APT_PACKAGES gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 wine64
  add_unique RPM_PACKAGES mingw64-gcc mingw64-gcc-c++ wine
fi
if contains_item "$TARGETS" aarch64; then
  add_unique APT_PACKAGES gcc-aarch64-linux-gnu g++-aarch64-linux-gnu qemu-user
  # RHEL does not provide stable package names for these cross tools in its
  # base repositories. Keep qemu-user in the plan when an enabled supplemental
  # repository provides it; stage the cross compiler separately otherwise.
  add_unique RPM_PACKAGES qemu-user
fi
if contains_item "$FUZZERS" afl; then
  add_unique APT_PACKAGES afl++
  add_unique RPM_PACKAGES aflplusplus
fi
if contains_item "$EXTRAS" build-recovery; then
  add_unique APT_PACKAGES build-essential pkg-config cmake ninja-build meson autoconf automake libtool
  add_unique RPM_PACKAGES gcc gcc-c++ pkgconf-pkg-config cmake ninja-build meson autoconf automake libtool
fi
if contains_item "$EXTRAS" sandbox; then
  add_unique APT_PACKAGES bubblewrap firejail
  add_unique RPM_PACKAGES bubblewrap firejail
fi
if contains_item "$EXTRAS" archives; then
  add_unique APT_PACKAGES zip unzip tar gzip xz-utils zstd
  add_unique RPM_PACKAGES zip unzip tar gzip xz zstd
fi

SUDO_PACKAGES_WORD=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  SUDO_PACKAGES_WORD="sudo"
fi

PACKAGE_MANAGER="$(detect_package_manager "$PACKAGE_MANAGER")"
if [[ "$NO_SYSTEM_PACKAGES" -eq 1 ]]; then
  PACKAGE_MANAGER="none"
fi

# install_packages PACKAGE...: install them together, or one at a time when the
# package manager refuses the set, so one missing or conflicting package does
# not keep the others (clang, make) off the host.
install_packages() {
  local package
  run_with_optional_prefix "$SUDO_PACKAGES_WORD" "$PACKAGE_MANAGER" install -y "$@" && return 0
  warn "$PACKAGE_MANAGER could not install these packages together; trying them one at a time."
  for package in "$@"; do
    run_with_optional_prefix "$SUDO_PACKAGES_WORD" "$PACKAGE_MANAGER" install -y "$package" \
      || warn "could not install $package; the language or target that needs it may not work."
  done
}

case "$PACKAGE_MANAGER" in
  apt-get)
    # Best-effort: an offline update may already have every required package.
    # Warn and continue when the mirror cannot be reached; the bundled BHF
    # binaries and runtimes can still be installed.
    if ! run_with_optional_prefix "$SUDO_PACKAGES_WORD" apt-get update; then
      warn "apt-get update failed (no network?); skipping dependency installation. Stage missing toolchains through your offline mirror and rerun, or use --no-system-packages. Continuing."
    else
      install_packages "${APT_PACKAGES[@]}"
    fi
    ;;
  dnf|yum)
    if ! run_with_optional_prefix "$SUDO_PACKAGES_WORD" "$PACKAGE_MANAGER" -y makecache; then
      warn "$PACKAGE_MANAGER makecache failed (no network?); skipping dependency installation. Stage missing toolchains through your RHEL repository mirror and rerun, or use --no-system-packages. Continuing."
    elif [[ "$DRY_RUN" -eq 1 ]]; then
      run_with_optional_prefix "$SUDO_PACKAGES_WORD" "$PACKAGE_MANAGER" install -y "${RPM_PACKAGES[@]}"
    else
      # RHEL base/AppStream and optional supplemental repositories expose
      # different subsets. Install every requested package that is available so
      # one absent optional lane (for example GNAT or Wine) cannot block C/C++.
      AVAILABLE_RPM_PACKAGES=()
      for package in "${RPM_PACKAGES[@]}"; do
        # RHEL 9 installs curl-minimal, which conflicts with the curl package.
        if [[ "$package" == curl ]] && command -v curl >/dev/null 2>&1; then
          continue
        fi
        if rpm -q "$package" >/dev/null 2>&1 \
          || "$PACKAGE_MANAGER" -q list --available "$package" >/dev/null 2>&1; then
          add_unique AVAILABLE_RPM_PACKAGES "$package"
        else
          warn "$package is unavailable in the enabled $PACKAGE_MANAGER repositories; its language/target lane may remain unavailable"
        fi
      done
      if [[ "${#AVAILABLE_RPM_PACKAGES[@]}" -gt 0 ]]; then
        install_packages "${AVAILABLE_RPM_PACKAGES[@]}"
      fi
    fi
    ;;
  none)
    printf 'Skipping system package dependency installation.\n'
    ;;
esac

clang_supports_bhf_coverage() {
  local compiler="$1"
  local runtime_lib="${2:-}"
  if [[ -n "$runtime_lib" ]]; then
    LD_LIBRARY_PATH="$runtime_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      "$compiler" -x c -c /dev/null -o /dev/null \
        -fsanitize-coverage=trace-pc-guard,trace-cmp >/dev/null 2>&1
  else
    "$compiler" -x c -c /dev/null -o /dev/null \
      -fsanitize-coverage=trace-pc-guard,trace-cmp >/dev/null 2>&1
  fi
}

if [[ "$DRY_RUN" -eq 0 ]] \
  && { [[ "$NO_SMOKE" -eq 0 ]] \
    || contains_item "$LANGUAGES" c \
    || contains_item "$LANGUAGES" cpp \
    || contains_item "$LANGUAGES" rust; }; then
  COVERAGE_CLANG_OK=0
  if command -v clang >/dev/null 2>&1 \
    && clang_supports_bhf_coverage "$(command -v clang)"; then
    COVERAGE_CLANG_OK=1
  else
    for SCL_ROOT in /opt/rh/llvm-toolset-7.0/root/usr /opt/rh/llvm-toolset-7/root/usr; do
      if [[ -x "$SCL_ROOT/bin/clang" ]] \
        && clang_supports_bhf_coverage "$SCL_ROOT/bin/clang" "$SCL_ROOT/lib64"; then
        COVERAGE_CLANG_OK=1
        break
      fi
    done
  fi
  if [[ "$COVERAGE_CLANG_OK" -ne 1 ]]; then
    case "${RPM_PLATFORM_VERSION:-}:$PACKAGE_MANAGER" in
      7:*|7.*:*)
        die "C, C++ and Rust fuzzing needs clang with SanitizerCoverage. On RHEL 7, enable the Red Hat Software Collections repository (rhel-server-rhscl-7-rpms), install llvm-toolset-7.0-clang and llvm-toolset-7.0-compiler-rt, then run this installer again" ;;
      *:none)
        die "C, C++ and Rust fuzzing needs clang with SanitizerCoverage, and this host has none. Install clang, llvm, lld and make, then run this installer again. To install without them, pass --no-smoke and leave c, cpp and rust out of --languages" ;;
      *)
        die "C, C++ and Rust fuzzing needs clang with SanitizerCoverage, and this host has none. Fix the $PACKAGE_MANAGER errors above or run '$PACKAGE_MANAGER install clang llvm lld make', then run this installer again" ;;
    esac
  fi
fi

if contains_item "$LANGUAGES" rust && [[ "$NO_RUSTUP" -eq 0 ]]; then
  # A dry run is a PLAN, not a probe of this host: show the full fresh-install
  # command sequence deterministically (rustup + nightly) regardless of what the
  # current machine happens to have, so `--dry-run` output is host-independent.
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run sh -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"
    run rustup toolchain install nightly
  else
    # rustup itself: install ONLY when absent. On an update the host already has
    # it, so it is never re-fetched. If it is absent on an offline host, fetching
    # it needs the network — warn and continue rather than aborting (pass
    # --no-rustup to skip this block entirely).
    if ! command -v rustup >/dev/null 2>&1; then
      if run sh -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"; then
        export PATH="$HOME/.cargo/bin:$PATH"
      else
        warn "rustup is not installed and could not be fetched (no network?). The Rust fuzzing lane needs a nightly toolchain; install it later on a connected host with 'rustup toolchain install nightly'. Continuing without it."
      fi
    fi
    # nightly toolchain: SKIP the (network-touching) install when it is already
    # present — the normal case for an UPDATE where Rust was set up while connected.
    # This is the fix for an offline update erroring on static.rust-lang.org. Only
    # fetch when genuinely missing, and never abort the install if that fetch fails
    # offline.
    if command -v rustup >/dev/null 2>&1; then
      if rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
        printf 'Rust nightly toolchain already installed; skipping download.\n'
      elif ! run rustup toolchain install nightly; then
        warn "could not install the Rust nightly toolchain (no network?). The Rust lane stays unavailable until you run 'rustup toolchain install nightly' on a connected host. Continuing."
      fi
    fi
  fi
else
  printf 'Skipping rustup nightly setup.\n'
fi

# Linux distributions do not expose one stable, distribution-independent
# package name for the current .NET SDK, SharpFuzz.CommandLine is a dotnet
# global tool, and esbuild may be project-local. Keep those choices explicit
# instead of silently adding a third-party feed or fetching npm/NuGet content.
if contains_item "$LANGUAGES" csharp; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'C# prerequisite: install a .NET 8 SDK and: dotnet tool install --global SharpFuzz.CommandLine\n'
  else
    command -v dotnet >/dev/null 2>&1 || warn "C# selected but no dotnet SDK is on PATH; install a .NET 8 SDK before fuzzing C#"
    if ! command -v sharpfuzz >/dev/null 2>&1 && [[ ! -x "${HOME}/.dotnet/tools/sharpfuzz" ]]; then
      warn "C# selected but SharpFuzz.CommandLine is missing; install it on a connected staging host with 'dotnet tool install --global SharpFuzz.CommandLine'"
    fi
  fi
fi
if contains_item "$LANGUAGES" typescript; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'TypeScript prerequisite: put esbuild on PATH or in the target project for npx --no-install esbuild.\n'
  elif ! command -v esbuild >/dev/null 2>&1; then
    warn "TypeScript selected but esbuild is not on PATH; a project-local esbuild reachable by 'npx --no-install esbuild' also works"
  fi
fi

[[ -d "$TOOL_DIR" ]] || die "missing tool directory: $TOOL_DIR"
[[ -f "$TOOL_DIR/bhf" ]] || die "missing BHF binary: $TOOL_DIR/bhf"

SUDO_INSTALL_WORD="$(sudo_prefix_for_path "$PREFIX")"

TIMESTAMP="$(date +%Y%m%d%H%M%S)"
NEW_PREFIX="${PREFIX}.new.$$"
BACKUP_PREFIX="${PREFIX}.backup.${TIMESTAMP}"
backup_suffix=1
while [[ -e "$BACKUP_PREFIX" || -L "$BACKUP_PREFIX" ]]; do
  BACKUP_PREFIX="${PREFIX}.backup.${TIMESTAMP}.${backup_suffix}"
  backup_suffix=$((backup_suffix + 1))
done

[[ ! -e "$NEW_PREFIX" && ! -L "$NEW_PREFIX" ]] || die "stage path already exists: $NEW_PREFIX"
run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir -p "$(dirname "$NEW_PREFIX")"
run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir "$NEW_PREFIX"
run_with_optional_prefix "$SUDO_INSTALL_WORD" cp -a "$TOOL_DIR/." "$NEW_PREFIX/"
# The documentation beside the bundle's README.md, laid out as in the bundle
# so its relative links resolve in the prefix too: the top-level guides and
# notices, VERSION, docs/, examples/, schemas/, the benchmark write-ups under
# benchmarks/, and the READMEs the guides link under docker/, evidence/,
# crates/ and SPDX/. The bundle's docs/ merges with the tool's docs/; the tool
# already carries c_runtime/.
for doc in "$BUNDLE_ROOT"/*.md "$BUNDLE_ROOT/LICENSE" "$BUNDLE_ROOT/NOTICE" \
  "$BUNDLE_ROOT/VERSION" "$BUNDLE_ROOT/docs" "$BUNDLE_ROOT/examples" \
  "$BUNDLE_ROOT/schemas" "$BUNDLE_ROOT/benchmarks" "$BUNDLE_ROOT/docker" \
  "$BUNDLE_ROOT/evidence" "$BUNDLE_ROOT/crates" "$BUNDLE_ROOT/SPDX"; do
  [[ -e "$doc" && ! -L "$doc" ]] || continue
  run_with_optional_prefix "$SUDO_INSTALL_WORD" cp -a "$doc" "$NEW_PREFIX/"
done

# Every user of the host may run bhf, and only the installing account may
# change it. An extracted bundle has the modes and the owner it was extracted
# with, which can be a user id that belongs to someone else on this host.
run_with_optional_prefix "$SUDO_INSTALL_WORD" chmod -R u+rwX,go+rX,go-w "$NEW_PREFIX"
if [[ -n "$SUDO_INSTALL_WORD" || "${EUID:-$(id -u)}" -eq 0 ]]; then
  run_with_optional_prefix "$SUDO_INSTALL_WORD" chown -R root:root "$NEW_PREFIX"
fi

if [[ -d "$PREFIX/corpora" ]]; then
  run_with_optional_prefix "$SUDO_INSTALL_WORD" rm -rf "$NEW_PREFIX/corpora"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" cp -a "$PREFIX/corpora" "$NEW_PREFIX/corpora"
fi

if [[ "$NO_CONTENT" -eq 0 ]]; then
  PACK_INSTALL=("$NEW_PREFIX/bhf" pack install "$PACK_MANIFEST" --root "$PACK_ROOT" --install-dir "$NEW_PREFIX/packs")
  if [[ -n "$TRUST_POLICY" ]]; then
    PACK_INSTALL+=(--policy "$TRUST_POLICY" --require-authenticated)
  fi
  PACK_INSTALL+=(--reported-install-dir "$PREFIX/packs")
  PACK_INSTALL_RESULT="$NEW_PREFIX/pack-install-result.json"
  PACK_INSTALL+=(--out "$PACK_INSTALL_RESULT")
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir -p "$NEW_PREFIX/packs"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" "${PACK_INSTALL[@]}"
else
  printf 'Skipping content pack installation.\n'
fi
# Keep the packs that are installed already. This bundle's own pack takes the
# place of one with its name, which an earlier install of the same version left.
for pack in "$PREFIX/packs"/*; do
  [[ -e "$pack" && ! -e "$NEW_PREFIX/packs/${pack##*/}" ]] || continue
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir -p "$NEW_PREFIX/packs"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" cp -a "$pack" "$NEW_PREFIX/packs/"
done

SEED_TAR="$PACK_ROOT/corpus/seeds.tar.gz"
if [[ "$INSTALL_SEEDS" -eq 1 && "$NO_CONTENT" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
  command -v python3 >/dev/null 2>&1 || die "--install-seeds requires python3 for safe archive validation"
  PACK_ID="$(capture_with_optional_prefix "$SUDO_INSTALL_WORD" python3 - "$PACK_INSTALL_RESULT" <<'PY'
import json
import re
import sys
with open(sys.argv[1], encoding="utf-8") as handle:
    result = json.load(handle)
pack_id = result.get("pack_id")
if result.get("valid") is not True or not isinstance(pack_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", pack_id):
    raise SystemExit("invalid installed pack result for seed extraction")
print(pack_id)
PY
)"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" rm -f "$PACK_INSTALL_RESULT"
  SEED_TAR="$NEW_PREFIX/packs/$PACK_ID/corpus/seeds.tar.gz"
  [[ -f "$SEED_TAR" && ! -L "$SEED_TAR" ]] || die "authenticated installed pack is missing seed archive: $SEED_TAR"
fi
if [[ "$INSTALL_SEEDS" -eq 1 && -f "$SEED_TAR" ]]; then
  command -v python3 >/dev/null 2>&1 || die "--install-seeds requires python3 for safe archive validation"
  SEED_SNAPSHOT="$NEW_PREFIX/.seeds-archive.$$"
  [[ ! -e "$SEED_SNAPSHOT" && ! -L "$SEED_SNAPSHOT" ]] || die "seed snapshot path already exists: $SEED_SNAPSHOT"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" python3 - "$SEED_TAR" "$SEED_SNAPSHOT" <<'PY'
import os
import stat
import sys

source, destination = sys.argv[1:]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
input_fd = os.open(source, flags)
try:
    source_stat = os.fstat(input_fd)
    if not stat.S_ISREG(source_stat.st_mode):
        raise SystemExit("seed archive must be a regular file")
    if source_stat.st_size > 2 * 1024 ** 3:
        raise SystemExit("seed archive exceeds 2 GiB compressed")
    output_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        total = 0
        while True:
            chunk = os.read(input_fd, 64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > 2 * 1024 ** 3:
                raise SystemExit("seed archive exceeds 2 GiB compressed")
            view = memoryview(chunk)
            while view:
                written = os.write(output_fd, view)
                if written <= 0:
                    raise SystemExit("could not write seed archive snapshot")
                view = view[written:]
        os.fsync(output_fd)
    finally:
        os.close(output_fd)
finally:
    os.close(input_fd)
PY
  run_with_optional_prefix "$SUDO_INSTALL_WORD" python3 - "$SEED_SNAPSHOT" <<'PY'
import sys
import tarfile

archive = sys.argv[1]
count = 0
total = 0
with tarfile.open(archive, "r:gz") as members:
    for member in members:
        count += 1
        name = member.name
        parts = name.split("/")
        if (count > 100000 or name.startswith("/") or ".." in parts
                or any(ord(char) < 32 for char in name)
                or not (member.isfile() or member.isdir())):
            raise SystemExit("unsafe seed archive member")
        if member.isfile():
            if member.size > 2 * 1024 ** 3:
                raise SystemExit("seed archive member exceeds 2 GiB")
            total += member.size
            if total > 20 * 1024 ** 3:
                raise SystemExit("seed archive exceeds 20 GiB uncompressed")
PY
  [[ ! -L "$NEW_PREFIX/corpora" ]] || die "refusing symlinked staged corpora directory"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir -p "$NEW_PREFIX/corpora"
  SEED_STAGE="$NEW_PREFIX/.seeds-stage.$$"
  [[ ! -e "$SEED_STAGE" && ! -L "$SEED_STAGE" ]] || die "seed stage path already exists: $SEED_STAGE"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mkdir "$SEED_STAGE"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" tar --no-same-owner --no-same-permissions \
    -C "$SEED_STAGE" -xzf "$SEED_SNAPSHOT"
  run_with_optional_prefix "$SUDO_INSTALL_WORD" rm -f "$SEED_SNAPSHOT"
  if [[ -e "$NEW_PREFIX/corpora/seeds" || -L "$NEW_PREFIX/corpora/seeds" ]]; then
    SEED_PREVIOUS="$NEW_PREFIX/corpora/seeds.previous.$TIMESTAMP"
    seed_backup_suffix=1
    while [[ -e "$SEED_PREVIOUS" || -L "$SEED_PREVIOUS" ]]; do
      SEED_PREVIOUS="$NEW_PREFIX/corpora/seeds.previous.$TIMESTAMP.$seed_backup_suffix"
      seed_backup_suffix=$((seed_backup_suffix + 1))
    done
    run_with_optional_prefix "$SUDO_INSTALL_WORD" mv -T "$NEW_PREFIX/corpora/seeds" "$SEED_PREVIOUS"
    printf 'Previous seed corpus retained at %s\n' "$SEED_PREVIOUS"
  fi
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mv -T "$SEED_STAGE" "$NEW_PREFIX/corpora/seeds"
fi

printf '+ '
quote_cmd "$NEW_PREFIX/bhf" --help
if [[ "$DRY_RUN" -eq 0 ]]; then
  "$NEW_PREFIX/bhf" --help >/dev/null
fi

if [[ "$NO_SMOKE" -eq 0 ]]; then
  [[ -d "$SMOKE_ROOT" ]] || die "missing pre-activation smoke fixture: $SMOKE_ROOT"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    command -v clang >/dev/null 2>&1 || die "pre-activation smoke requires clang; install clang or rerun with --no-smoke"
    command -v make >/dev/null 2>&1 || die "pre-activation smoke requires make; install make or rerun with --no-smoke"
  fi
  if [[ -z "$SMOKE_WORK_DIR" ]]; then
    SMOKE_WORK_DIR="${TMPDIR:-/tmp}/bhf-smoke.$$"
  fi
  run "$NEW_PREFIX/bhf" auto "$SMOKE_ROOT" \
    --work-dir "$SMOKE_WORK_DIR" \
    --languages c \
    --max-targets 1 \
    --per-target-time 1 \
    --iterations 8 \
    --single-pass \
    --no-discovery-cache
  printf 'Post-install smoke report: %s\n' "$SMOKE_WORK_DIR/auto/run.md"
else
  printf 'Skipping pre-activation bhf auto smoke test.\n'
fi

# All bundle-dependent operations have succeeded. The only mutable transition
# now is renaming the old prefix to a unique backup and activating this stage.
# Keep the stage on failure so an operator can inspect or retry it.
HAD_PREVIOUS=0
if [[ -e "$PREFIX" ]]; then
  run_with_optional_prefix "$SUDO_INSTALL_WORD" mv -T "$PREFIX" "$BACKUP_PREFIX"
  HAD_PREVIOUS=1
fi
if ! run_with_optional_prefix "$SUDO_INSTALL_WORD" mv -T "$NEW_PREFIX" "$PREFIX"; then
  if [[ "$HAD_PREVIOUS" -eq 1 ]]; then
    if run_with_optional_prefix "$SUDO_INSTALL_WORD" mv -T "$BACKUP_PREFIX" "$PREFIX"; then
      die "activation failed; previous install restored; staged files remain at $NEW_PREFIX"
    fi
    die "activation and restore failed; previous install is at $BACKUP_PREFIX and staged files are at $NEW_PREFIX"
  fi
  die "activation failed; staged files remain at $NEW_PREFIX"
fi
if [[ "$HAD_PREVIOUS" -eq 1 ]]; then
  printf 'Previous install moved to %s\n' "$BACKUP_PREFIX"
fi

if [[ "$NO_SYMLINK" -eq 0 ]]; then
  SUDO_BIN_WORD="$(sudo_prefix_for_path "$BIN_DIR")"
  run_with_optional_prefix "$SUDO_BIN_WORD" mkdir -p "$BIN_DIR"
  run_with_optional_prefix "$SUDO_BIN_WORD" ln -sfn "$PREFIX/bhf" "$BIN_DIR/bhf"
  if [[ -f "$PREFIX/bhf-daemon" ]]; then
    run_with_optional_prefix "$SUDO_BIN_WORD" ln -sfn "$PREFIX/bhf-daemon" "$BIN_DIR/bhf-daemon"
  fi
  if [[ -f "$PREFIX/bhf-bug-report" ]]; then
    run_with_optional_prefix "$SUDO_BIN_WORD" ln -sfn "$PREFIX/bhf-bug-report" "$BIN_DIR/bhf-bug-report"
  fi
fi

printf 'BHF installed at %s\n' "$PREFIX"
