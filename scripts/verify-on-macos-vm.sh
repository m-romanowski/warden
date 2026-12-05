#!/usr/bin/env bash
# Warden's Seatbelt enforcement tests, in the tart guest named below, driven over vsock.
# See docs/real-kernel-validation.md
set -euo pipefail

VM="${WARDEN_MACOS_VM:-warden-macos}"
GUEST_TREE="/Users/admin/warden-verify"
GUEST_JDK="/Users/admin/jdk-${WARDEN_MACOS_VM_JDK:-25}"
SOURCE_TREE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

unprovisioned() {
  echo "verify-on-macos-vm: $1" >&2
  echo "  prepare the guest with: ./scripts/provision-macos-vm.sh" >&2
  exit 2
}

command -v tart > /dev/null || unprovisioned "tart absent"
tart exec "${VM}" true 2> /dev/null || unprovisioned "guest '${VM}' does not answer its agent"
tart exec "${VM}" test -x "${GUEST_JDK}/bin/java" || unprovisioned "no JDK at ${GUEST_JDK}"
# The same four properties the gate's own decision checks, so a drifted marker asks for a re-provision.
MARKER_HOLDS='[[ -f /etc/warden-guest && ! -L /etc/warden-guest && "$(stat -f "%u %Mp%Lp" /etc/warden-guest)" == "0 0644" ]] && printf "warden-kernel-guest-1\n" | cmp -s - /etc/warden-guest'
tart exec "${VM}" bash -c "${MARKER_HOLDS}" \
  || unprovisioned "guest '${VM}' holds no /etc/warden-guest that root owns, mode 0644, with the current token, so its gate refuses to start. re-provision it once"

tar -cz --exclude build --exclude .git --exclude .gradle -C "${SOURCE_TREE}" . \
  | tart exec -i "${VM}" bash -euo pipefail -c "
      rm -rf '${GUEST_TREE}'
      mkdir -p '${GUEST_TREE}'
      tar -xz -C '${GUEST_TREE}'
    "

gates_arguments=""
if [[ "$#" -gt 0 ]]; then
  gates_arguments="$(printf ' %q' "$@")"
fi
set +e
tart exec "${VM}" bash -c "
  export JAVA_HOME='${GUEST_JDK}'
  export PATH=\"\${JAVA_HOME}/bin:\${PATH}\"
  bash '${GUEST_TREE}/scripts/run-gates.sh'${gates_arguments}
"
verdict=$?
set -e
tart exec "${VM}" bash -c 'rm -f /tmp/deny-matrix-*.log' || true
exit "${verdict}"
