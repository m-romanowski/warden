#!/usr/bin/env bash
# Installs every payload warden-core's macOS kernel tests run, at pinned versions. Each archive and
# rustup-init is checked against its pinned sha256 before it is unpacked or run. rustup checks the
# toolchain it fetches against its own channel manifest, and cargo builds the Rust probe with --locked,
# so Cargo.lock's checksums decide its crates. Go, Bun, OpenCode, the Rust toolchain and the two TLS
# probes go into one directory this script owns. Python and Node come from Homebrew, into Homebrew's
# own prefix. The kernel gate asks this script for the directory, so the tests and the script never
# disagree on it. A stamp records each payload's pin and the sha256 of its named executables, and a
# payload is reinstalled when either disagrees. Files beside those executables are not stamped.
#   usage: provision-macos-test-payloads.sh [directory]
#          provision-macos-test-payloads.sh [directory] --print-directory   prints the directory, installs nothing
#   directory: the argument, else $WARDEN_TEST_PAYLOADS, else warden-test-payloads in the home directory
# Exit 0 when every payload is in place, 2 when this machine cannot hold them (no macOS on arm64, no
# Command Line Tools, no Homebrew, or a directory this script does not own, cannot fully read, or that
# holds a symbolic link resolving outside it or a file with a second hard link), 1 on any other failure,
# a failed download included.
# See docs/real-kernel-validation.md
set -eEuo pipefail
trap 'exit 1' ERR

GO_VERSION="1.27.3"
GO_URL="https://go.dev/dl/go${GO_VERSION}.darwin-arm64.tar.gz"
GO_SHA256="dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2"
BUN_VERSION="1.3.14"
BUN_URL="https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-darwin-aarch64.zip"
BUN_SHA256="d8b96221828ad6f97ac7ac0ab7e95872341af763001e8803e8267652c2652620"
OPENCODE_VERSION="1.18.33"
OPENCODE_URL="https://github.com/anomalyco/opencode/releases/download/v${OPENCODE_VERSION}/opencode-darwin-arm64.zip"
OPENCODE_SHA256="24b12873e605b3db3387cb355f43ba7451cd6065c180d8c188663337d2eeb553"
RUSTUP_VERSION="1.29.2"
RUSTUP_URL="https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/aarch64-apple-darwin/rustup-init"
RUSTUP_SHA256="f7c7e11eb2e07f006e532a8aaac77b32f4527d305ac386c0c633ca6133d35ca9"
RUST_TOOLCHAIN="1.99.1"
PYTHON_FORMULA="python@3.15"
PYTHON_EXECUTABLE="bin/python3.15"
PYTHON_VERSION_PREFIX="Python 3.15."
NODE_FORMULA="node@24"
NODE_EXECUTABLE="bin/node"
NODE_VERSION_PREFIX="v24."

HOMEBREW="/opt/homebrew"
COMMAND_LINE_TOOLS="/Library/Developer/CommandLineTools"
OWNER_MARKER=".warden-test-payloads"
STAMP=".warden-stamp"
TREE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROBE_SOURCES="${TREE}/warden-core/src/test/payload-probes"

refuse() {
  echo "provision-macos-test-payloads: $1" >&2
  exit 2
}

print_only=0
named=()
for argument in "$@"; do
  if [[ "${argument}" == "--print-directory" ]]; then
    print_only=1
  else
    named+=("${argument}")
  fi
done
(( ${#named[@]} <= 1 )) || refuse "name at most one directory"
DIR="${named[0]:-${WARDEN_TEST_PAYLOADS:-${HOME}/warden-test-payloads}}"
if (( print_only )); then
  printf '%s\n' "${DIR}"
  exit 0
fi

[[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] || refuse "the payloads are pinned for macOS on arm64"
[[ -x "${COMMAND_LINE_TOOLS}/usr/bin/git" && -x /usr/bin/cc ]] \
  || refuse "no Command Line Tools at ${COMMAND_LINE_TOOLS}. Install them with: xcode-select --install"
[[ -x "${HOMEBREW}/bin/brew" ]] || refuse "no Homebrew at ${HOMEBREW}, which the Python and Node payloads come from"
[[ "${DIR}" == /* ]] || refuse "the payload directory must be an absolute path: ${DIR}"

refuse_unless_owned() {
  refuse_unless_readable "$1"
  [[ -z "$(find "$1" -mindepth 1 | sed -n 1p)" || -f "$1/${OWNER_MARKER}" ]] \
    || refuse "$1 holds files this script did not put there. Name an empty or new directory"
}

link_target() {
  local target
  target="$(readlink -n "$1" && printf x)" || return 1
  printf '%s' "${target%x}"
}

resolved_path() {
  local resolved
  resolved="$(/bin/realpath "$1" 2> /dev/null && printf x)" || return 1
  resolved="${resolved%x}"
  printf '%s' "${resolved%$'\n'}"
}

refuse_unless_readable() {
  [[ -d "$1" && ! -L "$1" ]] || refuse "$1 is not a directory"
  [[ -O "$1" && -r "$1" && -w "$1" && -x "$1" ]] || refuse "$1 is not a directory this user owns and can list"
  local owned="${2:-$(cd "$1" && pwd -P)}" unreadable foreign linked link resolved
  find "$1" -mindepth 1 > /dev/null 2>&1 || refuse "$1 holds entries this user cannot list"
  unreadable="$(find "$1" -mindepth 1 \( -type d ! -perm -u+rwx \) -o \( ! -type d ! -perm -u+r \) | sed -n 1p)"
  [[ -z "${unreadable}" ]] || refuse "$1 holds ${unreadable}, which this user cannot fully read"
  foreign="$(find "$1" -mindepth 1 ! -user "$(id -u)" | sed -n 1p)"
  [[ -z "${foreign}" ]] || refuse "$1 holds ${foreign}, which another user owns"
  linked="$(find "$1" -mindepth 1 -type f -links +1 | sed -n 1p)"
  [[ -z "${linked}" ]] || refuse "$1 holds ${linked}, which has another hard link"
  while IFS= read -r -d '' link; do
    resolved="$(resolved_path "${link}" && printf x)" || refuse "$1 holds the dangling symbolic link ${link}"
    resolved="${resolved%x}"
    [[ "${resolved}" == "${owned}" || "${resolved}" == "${owned}/"* ]] \
      || refuse "$1 holds the symbolic link ${link}, which resolves outside ${owned}"
  done < <(find "$1" -mindepth 1 -type l -print0)
}

if [[ -e "${DIR}" || -L "${DIR}" ]]; then
  refuse_unless_owned "${DIR}"
else
  mkdir -p "${DIR}"
fi
DIR="$(cd "${DIR}" && pwd -P)"
if [[ ! -e "${DIR}/${OWNER_MARKER}" ]]; then
  (set -C && : > "${DIR}/${OWNER_MARKER}")
fi
DOWNLOADS="${DIR}/downloads"
STAGING="${DIR}/staging"
CACHE="${DIR}/cache"

within() {
  local parent
  parent="$(cd "$(dirname "$1")" && pwd -P)"
  [[ "${parent}/" == "${DIR}/"* && ! -L "$1" ]] || {
    echo "provision-macos-test-payloads: refusing to touch $1, which resolves outside ${DIR}" >&2
    exit 1
  }
}

made() {
  within "$1"
  mkdir -p "$1"
  within "$1"
}

discard() {
  within "$1"
  [[ "$1" != "${DIR}" ]] || exit 1
  rm -rf -- "$1"
}

incoming() {
  mktemp -d "${DIR}/.incoming.XXXXXX"
}

place() {
  local written="$1" target="$2"
  within "${written}"
  within "${target}"
  mv -f "${written}" "${target}"
}

made "${DOWNLOADS}"
made "${DIR}/tools"
made "${DIR}/probes"
made "${CACHE}"

stamp_body() {
  local home="$1" pin="$2" executable
  shift 2
  printf '%s\n' "${pin}"
  for executable in "$@"; do
    if [[ -f "${home}/${executable}" && -x "${home}/${executable}" ]]; then
      (cd "${home}" && shasum -a 256 "${executable}")
    else
      printf 'absent  %s\n' "${executable}"
    fi
  done
}

stamped() {
  local stamp_file="$1"
  shift
  [[ -f "${stamp_file}" ]] && [[ "$(cat "${stamp_file}")" == "$(stamp_body "$@")" ]]
}

stamp() {
  local stamp_file="$1" landing
  shift
  landing="$(incoming)"
  stamp_body "$@" > "${landing}/stamp"
  place "${landing}/stamp" "${stamp_file}"
  discard "${landing}"
}

fetch() {
  local name="$1" url="$2" sha256="$3"
  local target="${DOWNLOADS}/${name}"
  within "${target}"
  if [[ -f "${target}" ]] && shasum -a 256 -c <<< "${sha256}  ${target}" > /dev/null 2>&1; then
    return 0
  fi
  local landing
  landing="$(incoming)"
  curl -sSL --retry 3 -o "${landing}/part" "${url}"
  if ! shasum -a 256 -c <<< "${sha256}  ${landing}/part" > /dev/null 2>&1; then
    echo "provision-macos-test-payloads: ${url} does not have the pinned sha256 ${sha256}" >&2
    shasum -a 256 "${landing}/part" >&2
    discard "${landing}"
    exit 1
  fi
  place "${landing}/part" "${target}"
  discard "${landing}"
}

fresh_staging() {
  if [[ -e "${STAGING}" ]]; then
    discard "${STAGING}"
  fi
  made "${STAGING}"
}

climbs_above() {
  local relative="${2#"$1"/}" location="" pending="$3" component step
  [[ "${relative}" != */* ]] || location="${relative%/*}"
  while [[ -n "${pending}" ]]; do
    component="${pending%%/*}"
    if [[ "${pending}" == */* ]]; then pending="${pending#*/}"; else pending=""; fi
    case "${component}" in
      "" | .) ;;
      ..)
        [[ -n "${location}" ]] || return 0
        if [[ "${location}" == */* ]]; then location="${location%/*}"; else location=""; fi
        ;;
      *)
        step="$1/${location:+${location}/}${component}"
        if [[ -L "${step}" ]]; then
          component="$(link_target "${step}" && printf x)"
          component="${component%x}"
          pending="${component}${pending:+/${pending}}"
        else
          location="${location:+${location}/}${component}"
        fi
        ;;
    esac
  done
  return 1
}

refuse_unless_self_contained() {
  local link target
  within "$1"
  refuse_unless_readable "$1"
  while IFS= read -r -d '' link; do
    target="$(link_target "${link}" && printf x)"
    target="${target%x}"
    [[ "${target}" != /* ]] || refuse "$1 holds the absolute symbolic link ${link}, which a move would break"
    if climbs_above "$1" "${link}" "${target}"; then
      refuse "$1 holds the symbolic link ${link}, whose target climbs above it, which a move would break"
    fi
  done < <(find "$1" -mindepth 1 -type l -print0)
}

replace_with_staged() {
  local staged="$1" home="$2" refused
  (refuse_unless_self_contained "${staged}") || {
    refused=$?
    discard "${STAGING}"
    exit "${refused}"
  }
  if [[ -e "${home}" || -L "${home}" ]]; then
    discard "${home}"
  fi
  within "${home}"
  mv "${staged}" "${home}"
}

install_go() {
  local home="${DIR}/go" pin="go ${GO_VERSION} ${GO_SHA256}"
  stamped "${home}/${STAMP}" "${home}" "${pin}" bin/go && return 0
  fetch "go.tar.gz" "${GO_URL}" "${GO_SHA256}"
  fresh_staging
  tar -xzf "${DOWNLOADS}/go.tar.gz" -C "${STAGING}"
  replace_with_staged "${STAGING}/go" "${home}"
  stamp "${home}/${STAMP}" "${home}" "${pin}" bin/go
}

install_zipped() {
  local name="$1" url="$2" sha256="$3" version="$4" top="$5" executable="$6"
  local home="${DIR}/tools/${name}" pin="${name} ${version} ${sha256}"
  stamped "${home}/${STAMP}" "${home}" "${pin}" "${executable}" && return 0
  fetch "${name}.zip" "${url}" "${sha256}"
  fresh_staging
  unzip -q "${DOWNLOADS}/${name}.zip" -d "${STAGING}/unpacked"
  replace_with_staged "${STAGING}/unpacked${top}" "${home}"
  stamp "${home}/${STAMP}" "${home}" "${pin}" "${executable}"
}

install_rust() {
  local home="${DIR}/rust" pin="rustup ${RUSTUP_VERSION} ${RUSTUP_SHA256} toolchain ${RUST_TOOLCHAIN}"
  local cargo="cargo/bin/cargo" rustc="rustup/toolchains/${RUST_TOOLCHAIN}-aarch64-apple-darwin/bin/rustc"
  stamped "${home}/${STAMP}" "${home}" "${pin}" "${cargo}" "${rustc}" && return 0
  fetch "rustup-init" "${RUSTUP_URL}" "${RUSTUP_SHA256}"
  within "${DOWNLOADS}/rustup-init"
  chmod +x "${DOWNLOADS}/rustup-init"
  fresh_staging
  made "${STAGING}/rust"
  RUSTUP_HOME="${STAGING}/rust/rustup" CARGO_HOME="${STAGING}/rust/cargo" "${DOWNLOADS}/rustup-init" -y --quiet \
    --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" > /dev/null
  replace_with_staged "${STAGING}/rust" "${home}"
  stamp "${home}/${STAMP}" "${home}" "${pin}" "${cargo}" "${rustc}"
}

sources_digest() {
  (cd "$1" && find . -type f -not -path './target/*' | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | cut -d ' ' -f 1)
}

build_go_probe() {
  local pin
  pin="goprobe ${GO_VERSION} $(sources_digest "${PROBE_SOURCES}/go")"
  stamped "${DIR}/probes/.goprobe-stamp" "${DIR}/probes" "${pin}" goprobe && return 0
  local landing
  landing="$(incoming)"
  (cd "${PROBE_SOURCES}/go" && GOTOOLCHAIN=local GOFLAGS='' GOCACHE="${CACHE}/go-build" GOPATH="${CACHE}/gopath" \
    "${DIR}/go/bin/go" build -trimpath -o "${landing}/goprobe" main.go)
  place "${landing}/goprobe" "${DIR}/probes/goprobe"
  discard "${landing}"
  stamp "${DIR}/probes/.goprobe-stamp" "${DIR}/probes" "${pin}" goprobe
}

build_rust_probe() {
  local pin
  pin="rustprobe ${RUST_TOOLCHAIN} $(sources_digest "${PROBE_SOURCES}/rust")"
  stamped "${DIR}/probes/.rustprobe-stamp" "${DIR}/probes" "${pin}" rustprobe && return 0
  made "${CACHE}/rust-target"
  RUSTUP_HOME="${DIR}/rust/rustup" CARGO_HOME="${DIR}/rust/cargo" RUSTUP_TOOLCHAIN="${RUST_TOOLCHAIN}" \
    "${DIR}/rust/cargo/bin/cargo" build --quiet --release --locked \
    --manifest-path "${PROBE_SOURCES}/rust/Cargo.toml" --target-dir "${CACHE}/rust-target"
  local landing
  landing="$(incoming)"
  cp "${CACHE}/rust-target/release/rustprobe" "${landing}/rustprobe"
  place "${landing}/rustprobe" "${DIR}/probes/rustprobe"
  discard "${landing}"
  stamp "${DIR}/probes/.rustprobe-stamp" "${DIR}/probes" "${pin}" rustprobe
}

install_formula() {
  local formula="$1" executable="${HOMEBREW}/opt/$1/$2" version_prefix="$3"
  if [[ ! -x "${executable}" ]]; then
    HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1 \
      "${HOMEBREW}/bin/brew" install --quiet "${formula}"
  fi
  local version
  version="$("${executable}" --version 2>&1)"
  [[ "${version}" == "${version_prefix}"* ]] || {
    echo "provision-macos-test-payloads: ${executable} reports ${version}, the tests are pinned to ${version_prefix}*" >&2
    exit 1
  }
}

install_go
install_zipped "bun-darwin-aarch64" "${BUN_URL}" "${BUN_SHA256}" "${BUN_VERSION}" "/bun-darwin-aarch64" "bun"
install_zipped "opencode" "${OPENCODE_URL}" "${OPENCODE_SHA256}" "${OPENCODE_VERSION}" "" "opencode"
install_rust
build_go_probe
build_rust_probe
install_formula "${PYTHON_FORMULA}" "${PYTHON_EXECUTABLE}" "${PYTHON_VERSION_PREFIX}"
install_formula "${NODE_FORMULA}" "${NODE_EXECUTABLE}" "${NODE_VERSION_PREFIX}"
for transient in "${STAGING}" "${DOWNLOADS}" "${CACHE}" "${DIR}"/.incoming.*; do
  if [[ -e "${transient}" ]]; then
    discard "${transient}"
  fi
done

for executable in "${DIR}/go/bin/go" "${DIR}/tools/bun-darwin-aarch64/bun" "${DIR}/tools/opencode/opencode" \
  "${DIR}/probes/goprobe" "${DIR}/probes/rustprobe" "${HOMEBREW}/opt/${PYTHON_FORMULA}/${PYTHON_EXECUTABLE}" \
  "${HOMEBREW}/opt/${NODE_FORMULA}/${NODE_EXECUTABLE}"; do
  [[ -x "${executable}" ]] || {
    echo "provision-macos-test-payloads: ${executable} is missing after provisioning" >&2
    exit 1
  }
  echo "provisioned ${executable}"
done
echo "payloads in ${DIR}"
