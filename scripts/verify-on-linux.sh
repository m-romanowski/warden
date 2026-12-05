#!/usr/bin/env bash
# Warden's AppArmor and bwrap enforcement tests, in the Lima guest named below.
# See docs/real-kernel-validation.md
set -euo pipefail

VM="${WARDEN_LINUX_VM:-warden-linux}"
SOURCE_TREE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

guest_home() {
  local home
  home="$(limactl shell "${VM}" -- printenv HOME)"
  [[ "${home}" =~ ^/home/[a-z_][a-z0-9_.-]*$ ]] || {
    echo "$1: refusing to use an unexpected guest home '${home}'" >&2
    exit 2
  }
  printf '%s' "${home}"
}

if ! limactl list --format '{{.Name}} {{.Status}}' | grep -q "^${VM} Running$"; then
  echo "verify-on-linux: VM '${VM}' is not running. Start it with: limactl start ${VM}" >&2
  exit 2
fi

GUEST_TREE="$(guest_home verify-on-linux)/warden-verify"

# Every destructive command below interpolates this path, so its shape is checked, not assumed.
[[ "${GUEST_TREE}" =~ ^/home/[a-z_][a-z0-9_.-]*/warden-verify$ ]] || {
  echo "verify-on-linux: refusing to use '${GUEST_TREE}' as the guest tree" >&2
  exit 2
}

# The same four properties the gate's own decision checks, so a drifted marker asks for a re-provision.
MARKER_HOLDS='[[ -f /etc/warden-guest && ! -L /etc/warden-guest && "$(stat -c "%u %a" /etc/warden-guest)" == "0 644" ]] && printf "warden-kernel-guest-1\n" | cmp -s - /etc/warden-guest'

if ! limactl shell "${VM}" -- bash -c "${MARKER_HOLDS}"; then
  echo "verify-on-linux: guest '${VM}' holds no /etc/warden-guest that root owns, mode 0644, with the current token," >&2
  echo "  so its gate refuses to start. re-provision it once with: ./scripts/provision-linux-vm.sh" >&2
  exit 2
fi

limactl shell "${VM}" -- bash -euo pipefail -c "
  rm -rf '${GUEST_TREE}'
  mkdir -p '${GUEST_TREE}'
  rsync -a --exclude build --exclude .git --exclude .gradle '${SOURCE_TREE}/' '${GUEST_TREE}/'
"

set +e
limactl shell "${VM}" -- bash "${GUEST_TREE}/scripts/run-gates.sh" "$@"
verdict=$?
set -e
limactl shell "${VM}" -- bash -c 'rm -f /tmp/deny-matrix-*.log'
exit "${verdict}"
