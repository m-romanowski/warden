#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  echo "Usage: $0 macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race"
  echo "Run from the host after the guest has been assigned and started."
  echo "Includes V13 boundary probes for rows 5, 12 and 13; row 12 requires tmux in the guest."
  echo "linux-real-tui measures installed Claude/OpenCode via public EMBEDDED; no login or model requests."
  echo "Copies the committed tree to a new guest directory and collects its log, XML and HTML reports."
  exit 0
fi
case "${1:-}" in
  macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race) round7_platform="$1" ;;
  *) echo "Usage: $0 macos|linux|linux-real-tui|linux-opencode-tui|linux-embedded-control|linux-embedded-fast-exit|macos-embedded-control|macos-inherit-race" >&2; exit 2 ;;
esac
round7_source="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "$(git -C "${round7_source}" status --porcelain)" ]]; then
  echo "Commit the source changes first so the reports identify an exact revision." >&2
  exit 2
fi
round7_revision="$(git -C "${round7_source}" rev-parse HEAD)"
round7_run="$(date -u +%Y%m%dT%H%M%SZ)-$$"
round7_reports="$(mktemp -d "${TMPDIR:-/tmp}/warden-terminal-round7.XXXXXX")"
printf '%s\n' "${round7_revision}" > "${round7_reports}/SOURCE_REVISION"
if [[ "${round7_platform}" == *-embedded-control ]]; then
  round7_scope="Public EMBEDDED stop/state/resume/close, live proxy and another session, plus inner shell fg. Kernel measurements required."
elif [[ "${round7_platform}" == linux-real-tui || "${round7_platform}" == linux-opencode-tui ]]; then
  round7_scope="Real installed Claude/OpenCode; direct backend continue and inner shell fg. Resize redraw needs screen review."
else
  round7_scope="Functional matrix plus V13 boundary probes. Release requires reviewing boundary results; tmux covers one real emulator."
fi
printf '%s\n' "${round7_scope}" > "${round7_reports}/SCOPE"

if [[ "${round7_platform}" == macos || "${round7_platform}" == macos-embedded-control || "${round7_platform}" == macos-inherit-race ]]; then
  round7_vm="${WARDEN_MACOS_VM:-warden-macos}"
  guest() { tart exec "${round7_vm}" "$@"; }
  stream_to_guest() { tart exec -i "${round7_vm}" "$@"; }
  round7_home=/Users/admin
else
  round7_vm="${WARDEN_LINUX_VM:-warden-linux}"
  guest() { limactl --tty=false shell "${round7_vm}" -- "$@"; }
  stream_to_guest() { limactl --tty=false shell "${round7_vm}" -- "$@"; }
  round7_home="$(guest printenv HOME)"
  [[ "${round7_home}" =~ ^/home/[a-z_][a-z0-9_.-]*$ ]] || { echo "Unexpected Linux guest home" >&2; exit 2; }
fi
if ! guest true; then
  echo "Guest '${round7_vm}' is unavailable. Start the assigned guest first." >&2
  exit 2
fi
round7_tree="${round7_home}/warden-terminal-round7-${round7_run}"
printf '%s\n' "${round7_tree}" > "${round7_reports}/GUEST_TREE"
echo "${round7_scope}"
echo "Source: ${round7_revision}"
echo "Guest tree: ${round7_tree}"
echo "Host reports: ${round7_reports}"
git -C "${round7_source}" archive --format=tar HEAD \
  | stream_to_guest /bin/bash -euo pipefail -c 'umask 077; mkdir "$1"; tar -xf - -C "$1"' bash "${round7_tree}"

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
    round7_java="$(readlink -f "$(command -v java)")"
    export JAVA_HOME="${round7_java%/bin/java}"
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
' bash "${round7_tree}" "${round7_platform}" "${round7_revision}" \
  "${WARDEN_TEST_CLAUDE_EXECUTABLE:-}" "${WARDEN_TEST_OPENCODE_EXECUTABLE:-}" \
  "${WARDEN_TEST_CLAUDE_INSTALLATION:-}" "${WARDEN_TEST_OPENCODE_INSTALLATION:-}" \
  "${WARDEN_TEST_CLAUDE_READY_REGEX:-}" "${WARDEN_TEST_OPENCODE_READY_REGEX:-}" 2>&1 | tee "${round7_reports}/build.log"
round7_statuses=("${PIPESTATUS[@]}")
guest /bin/bash -euo pipefail -c '
  cd "$1/warden-core/build"
  artifacts=(test-results/kernelEnforcementGate reports/tests/kernelEnforcementGate)
  if [[ -d real-tui-audits ]]; then artifacts+=(real-tui-audits); fi
  tar -cf - "${artifacts[@]}"
' bash "${round7_tree}" | tar -xf - -C "${round7_reports}"
round7_collection=$?
set -e
printf '%s\n' "${round7_statuses[0]}" > "${round7_reports}/EXIT_CODE"
echo "Reports: ${round7_reports}"
if [[ "${round7_statuses[0]}" != 0 ]]; then exit "${round7_statuses[0]}"; fi
if [[ "${round7_statuses[1]}" != 0 || "${round7_collection}" != 0 ]]; then
  echo "The report collection was incomplete." >&2
  exit 2
fi
