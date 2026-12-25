#!/usr/bin/env bash
# One-time provisioning of the Linux guest that runs warden's AppArmor and bwrap enforcement tests.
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

command -v limactl > /dev/null || {
  echo "provision-linux-vm: limactl absent. brew install lima" >&2
  exit 2
}

status="$(limactl list --format '{{.Name}} {{.Status}}' | awk -v vm="${VM}" '$1 == vm { print $2 }')"

if [[ -z "${status}" ]]; then
  echo "== creating ${VM} =="
  limactl create --name="${VM}" "${SOURCE_TREE}/scripts/linux-guest.yaml" --tty=false
  status=Stopped
fi

if [[ "${status}" != "Running" ]]; then
  echo "== starting ${VM} =="
  limactl start "${VM}" --tty=false
fi

STAGE="$(guest_home provision-linux-vm)/warden-provision"

# Every destructive command below interpolates this path, so its shape is checked, not assumed.
[[ "${STAGE}" =~ ^/home/[a-z_][a-z0-9_.-]*/warden-provision$ ]] || {
  echo "provision-linux-vm: refusing to use '${STAGE}' as the guest tree" >&2
  exit 2
}

echo "== installing the AppArmor policy helper in the guest, and marking it as this repository's guest =="
limactl shell "${VM}" -- bash -euo pipefail -c "
  rm -rf '${STAGE}'
  mkdir -p '${STAGE}'
  rsync -a '${SOURCE_TREE}/scripts/' '${STAGE}/'
  sudo '${STAGE}/install-apparmor-policy.sh' \"\$(whoami)\"
  printf 'warden-kernel-guest-1\\n' > '${STAGE}/warden-guest'
  sudo install -o root -m 0644 '${STAGE}/warden-guest' /etc/warden-guest
  rm -rf '${STAGE}'
"

echo "== the guest's enforcement toolchain =="
limactl shell "${VM}" -- bash -lc '
  echo "os:      $(. /etc/os-release; echo "${PRETTY_NAME}")"
  echo "kernel:  $(uname -r)"
  echo "java:    $(java -version 2>&1 | head -n 1)"
  echo "bwrap:   $(bwrap --version)"
  echo "parser:  $(apparmor_parser --version | head -n 1)"
  echo "cc:      $(cc --version | head -n 1)"
  installed="$(cat /var/lib/warden-guest/packages-installed 2> /dev/null)"
  echo "apt:     ${installed:-no first-boot marker, so this guest installs its packages at every start}"
  echo "policy:  $(ls /usr/local/sbin/warden-apparmor-policy)"
  echo "marker:  $(stat -c "%U %a" /etc/warden-guest) $(cat /etc/warden-guest)"
  echo "userns:  kernel.apparmor_restrict_unprivileged_userns=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)"
'

echo "provisioned ${VM}"
