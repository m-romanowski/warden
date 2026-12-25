#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  echo "Usage: $0 macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race"
  echo "Run from the host after the guest has been assigned and started."
  echo "Includes the boundary probes, one of them needs tmux in the guest."
  echo "linux-real-tui measures installed Claude/OpenCode via public EMBEDDED; no login or model requests."
  echo "Copies the committed tree to a new guest directory and collects its log, XML and HTML reports."
  exit 0
fi
case "${1:-}" in
  macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race) terminal_platform="$1" ;;
  *) echo "Usage: $0 macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race" >&2; exit 2 ;;
esac
terminal_source="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "$(git -C "${terminal_source}" status --porcelain)" ]]; then
  echo "Commit the source changes first so the reports identify an exact revision." >&2
  exit 2
fi
terminal_revision="$(git -C "${terminal_source}" rev-parse HEAD)"
terminal_run="$(date -u +%Y%m%dT%H%M%SZ)-$$"
terminal_reports="$(mktemp -d "${TMPDIR:-/tmp}/warden-terminal.XXXXXX")"
printf '%s\n' "${terminal_revision}" > "${terminal_reports}/SOURCE_REVISION"
if [[ "${terminal_platform}" == *-embedded-control ]]; then
  terminal_scope="Public EMBEDDED stop/state/resume/close, live proxy and another session, plus inner shell fg. Kernel measurements required."
elif [[ "${terminal_platform}" == linux-real-tui || "${terminal_platform}" == linux-opencode-tui ]]; then
  terminal_scope="Real installed Claude/OpenCode; direct backend continue and inner shell fg. Resize redraw needs screen review."
else
  terminal_scope="Functional matrix plus boundary probes. Release requires reviewing boundary results; tmux covers one real emulator."
fi
printf '%s\n' "${terminal_scope}" > "${terminal_reports}/SCOPE"

if [[ "${terminal_platform}" == macos || "${terminal_platform}" == macos-embedded-control || "${terminal_platform}" == macos-inherit-race ]]; then
  terminal_vm="${WARDEN_MACOS_VM:-warden-macos}"
  guest() { tart exec "${terminal_vm}" "$@"; }
  stream_to_guest() { tart exec -i "${terminal_vm}" "$@"; }
  terminal_home=/Users/admin
else
  terminal_vm="${WARDEN_LINUX_VM:-warden-linux}"
  guest() { limactl --tty=false shell "${terminal_vm}" -- "$@"; }
  stream_to_guest() { limactl --tty=false shell "${terminal_vm}" -- "$@"; }
  terminal_home="$(guest printenv HOME)"
  [[ "${terminal_home}" =~ ^/home/[a-z_][a-z0-9_.-]*$ ]] || { echo "Unexpected Linux guest home" >&2; exit 2; }
fi
if ! guest true; then
  echo "Guest '${terminal_vm}' is unavailable. Start the assigned guest first." >&2
  exit 2
fi
terminal_tree="${terminal_home}/warden-terminal-${terminal_run}"
printf '%s\n' "${terminal_tree}" > "${terminal_reports}/GUEST_TREE"
echo "${terminal_scope}"
echo "Source: ${terminal_revision}"
echo "Guest tree: ${terminal_tree}"
echo "Host reports: ${terminal_reports}"
git -C "${terminal_source}" archive --format=tar HEAD \
  | stream_to_guest /bin/bash -euo pipefail -c 'umask 077; mkdir "$1"; tar -xf - -C "$1"' bash "${terminal_tree}"

set +e
guest /bin/bash -euo pipefail -c '
  cd "$1"
  if [[ "$2" == macos || "$2" == macos-embedded-control || "$2" == macos-inherit-race ]]; then
    export JAVA_HOME=/Users/admin/jdk-25
    export PATH="$JAVA_HOME/bin:/opt/homebrew/bin:$PATH"
    tests=("*SessionSocketTerminalEnforcementTest*" "*SessionSocketShimEnforcementTest*"
      "*SeatbeltProfileGeneratorEnforcementTest*"
      "*SessionSocketCrossJvmEnforcementTest.observedChildrenThatLeaveTheGroupAreStoppedAfterRootExit"
      "*TerminalBoundaryEnforcementTest*" "*MacOsOwnPtyRefusalEnforcementTest*" "*EmbeddedTerminalControlEnforcementTest*"
      "*CharacterDeviceCeilingEnforcementTest*" "*MacOsOrphanDiscoveryKernelTest*")
  else
    terminal_java="$(readlink -f "$(command -v java)")"
    export JAVA_HOME="${terminal_java%/bin/java}"
    export PATH="$JAVA_HOME/bin:$PATH"
    tests=("*LinuxTerminalEnforcementTest*" "*LinuxPayloadPtyEnforcementTest*"
      "dev.marcinromanowski.warden.core.PayloadPtyEnforcementTest" "*TerminalBoundaryEnforcementTest*"
      "*EmbeddedTerminalControlEnforcementTest*" "*LinuxEmbeddedGateEnforcementTest*")
  fi
  if [[ "$2" == linux-real-tui || "$2" == linux-opencode-tui ]]; then
    if [[ -n "$4" ]]; then export WARDEN_TEST_CLAUDE_EXECUTABLE="$4"; fi
    if [[ -n "$5" ]]; then export WARDEN_TEST_OPENCODE_EXECUTABLE="$5"; fi
    if [[ -n "$6" ]]; then export WARDEN_TEST_CLAUDE_INSTALLATION="$6"; fi
    if [[ -n "$7" ]]; then export WARDEN_TEST_OPENCODE_INSTALLATION="$7"; fi
    if [[ -n "$8" ]]; then export WARDEN_TEST_CLAUDE_READY_REGEX="$8"; fi
    if [[ -n "$9" ]]; then export WARDEN_TEST_OPENCODE_READY_REGEX="$9"; fi
    tests=("*LinuxRealTuiEnforcementTest*")
    if [[ "$2" == linux-opencode-tui ]]; then tests=("*LinuxRealTuiEnforcementTest.openCode*"); fi
    mkdir -p warden-core/build/real-tui-audits
    for application in claude opencode; do
      echo "Application prerequisite: $application"
      command -v "$application" || true
    done
  fi
  if [[ "$2" == linux-embedded-fast-exit ]]; then tests=("*LinuxEmbeddedGateEnforcementTest*"); fi
  if [[ "$2" == macos-inherit-race ]]; then tests=("*SessionSocketTerminalEnforcementTest.foregroundCanReturnBeforeTheResumerObservesTheShell"); fi
  if [[ "$2" == *-embedded-control ]]; then tests=("*EmbeddedTerminalControlEnforcementTest*"); fi
  printf "%s\n" "$3" > SOURCE_REVISION
  filters=()
  for selection in "${tests[@]}"; do filters+=(--tests "$selection"); done
  ./gradlew --offline --console=plain --no-daemon :warden-core:kernelEnforcementGate "${filters[@]}"
' bash "${terminal_tree}" "${terminal_platform}" "${terminal_revision}" \
  "${WARDEN_TEST_CLAUDE_EXECUTABLE:-}" "${WARDEN_TEST_OPENCODE_EXECUTABLE:-}" \
  "${WARDEN_TEST_CLAUDE_INSTALLATION:-}" "${WARDEN_TEST_OPENCODE_INSTALLATION:-}" \
  "${WARDEN_TEST_CLAUDE_READY_REGEX:-}" "${WARDEN_TEST_OPENCODE_READY_REGEX:-}" 2>&1 | tee "${terminal_reports}/build.log"
terminal_statuses=("${PIPESTATUS[@]}")
guest /bin/bash -euo pipefail -c '
  cd "$1/warden-core/build"
  artifacts=(test-results/kernelEnforcementGate reports/tests/kernelEnforcementGate)
  if [[ -d real-tui-audits ]]; then artifacts+=(real-tui-audits); fi
  tar -cf - "${artifacts[@]}"
' bash "${terminal_tree}" | tar -xf - -C "${terminal_reports}"
terminal_collection=$?
set -e
printf '%s\n' "${terminal_statuses[0]}" > "${terminal_reports}/EXIT_CODE"
echo "Reports: ${terminal_reports}"
if [[ "${terminal_statuses[0]}" != 0 ]]; then exit "${terminal_statuses[0]}"; fi
if [[ "${terminal_statuses[1]}" != 0 || "${terminal_collection}" != 0 ]]; then
  echo "The report collection was incomplete." >&2
  exit 2
fi
