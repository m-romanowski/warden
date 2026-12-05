#!/usr/bin/env bash
# The primary validation gate: every enforcement test, on a real kernel, on both platforms.
# Locally both halves run in a guest. WARDEN_GATE_NATIVE=1 makes a GitHub-hosted runner the subject.
# See docs/real-kernel-validation.md
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

status=0
host="$(uname -s)"

if [[ "${WARDEN_GATE_NATIVE:-0}" == "1" ]]; then
  if [[ "${GITHUB_ACTIONS:-}" != "true" || "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]]; then
    echo "the native branch is for a GitHub-hosted runner, a fresh VM per job, and this is not one." >&2
    echo "  On this machine, run it without WARDEN_GATE_NATIVE, which runs both halves in their guests." >&2
    exit 2
  fi
  echo "== native (${host}) == this GitHub-hosted runner is the subject"
  ./scripts/run-gates.sh || status=$?
  echo "gate-status=${status}"
  exit "${status}"
fi

echo "== macos (tart) =="
if [[ "${host}" != "Darwin" ]]; then
  echo "  the Seatbelt half needs a macOS host. On ${host}, run the AppArmor half with" >&2
  echo "  ./scripts/verify-on-linux.sh, which runs it in the Linux guest." >&2
  status=4
elif ! command -v tart > /dev/null; then
  echo "  tart absent: the Seatbelt half did not run. brew install openai/tools/tart" >&2
  status=4
else
  set +e
  ./scripts/verify-on-macos-vm.sh
  macos_status=$?
  set -e
  [[ "${macos_status}" -eq 0 ]] || status="${macos_status}"
fi

echo "== linux (lima) =="
if ! command -v limactl > /dev/null; then
  echo "  limactl absent: the AppArmor half did not run" >&2
  status=$(( status == 0 ? 4 : status ))
else
  set +e
  ./scripts/verify-on-linux.sh
  linux_status=$?
  set -e
  [[ "${linux_status}" -eq 0 ]] || status="${linux_status}"
fi

echo "gate-status=${status}"
exit "${status}"
