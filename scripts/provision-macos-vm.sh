#!/usr/bin/env bash
# One-time provisioning of the macOS guest that runs warden's Seatbelt enforcement tests.
# See docs/real-kernel-validation.md
set -euo pipefail

VM="${WARDEN_MACOS_VM:-warden-macos}"
IMAGE="${WARDEN_MACOS_VM_IMAGE:-ghcr.io/cirruslabs/macos-tahoe-base:latest}"
JDK_VERSION="${WARDEN_MACOS_VM_JDK:-25}"
MEMORY_MIB="${WARDEN_MACOS_VM_MEMORY:-6144}"
GUEST_JDK="/Users/admin/jdk-${JDK_VERSION}"

command -v tart > /dev/null || {
  echo "provision-macos-vm: tart absent. brew install openai/tools/tart" >&2
  exit 2
}

state() {
  tart list --format json | python3 -c '
import json, sys
name = sys.argv[1]
for entry in json.load(sys.stdin):
    if entry["Name"] == name and entry["Source"] == "local":
        print(entry["State"])
        break
' "${VM}"
}

if [[ -z "$(state)" ]]; then
  echo "== cloning ${VM} from ${IMAGE} =="
  tart clone "${IMAGE}" "${VM}"
fi

if [[ "$(state)" != "running" ]]; then
  tart set "${VM}" --memory "${MEMORY_MIB}"
fi

if [[ "$(state)" != "running" ]]; then
  echo "== booting ${VM} =="
  nohup tart run "${VM}" --no-graphics > "${TMPDIR:-/tmp}/tart-${VM}.log" 2>&1 &
  disown
fi

echo "== waiting for the guest agent =="
for _ in $(seq 1 120); do
  if tart exec "${VM}" true 2> /dev/null; then break; fi
  sleep 5
done
tart exec "${VM}" true || {
  echo "provision-macos-vm: the guest agent never answered" >&2
  exit 3
}
echo "   ${VM} answers as $(tart exec "${VM}" whoami)"

echo "== installing the JDK =="
tart exec "${VM}" bash -euo pipefail -c "
if [[ -x '${GUEST_JDK}/bin/java' ]]; then
  echo \"jdk-present \$('${GUEST_JDK}/bin/java' -version 2>&1 | head -n 1)\"
  exit 0
fi
rm -rf /Users/admin/jdk-download
mkdir -p /Users/admin/jdk-download
curl -fsSL 'https://api.adoptium.net/v3/binary/latest/${JDK_VERSION}/ga/mac/aarch64/jdk/hotspot/normal/eclipse' \
  -o /Users/admin/jdk-download/jdk.tar.gz
tar -xzf /Users/admin/jdk-download/jdk.tar.gz -C /Users/admin/jdk-download
home=\$(find /Users/admin/jdk-download -maxdepth 3 -type d -path '*Contents*' -name Home | head -n 1)
[[ -n \"\${home}\" ]] || { echo 'no Contents/Home in the extracted JDK' >&2; exit 4; }
rm -rf '${GUEST_JDK}'
mv \"\${home}\" '${GUEST_JDK}'
rm -rf /Users/admin/jdk-download
'${GUEST_JDK}/bin/java' -version 2>&1 | head -n 1
"

echo "== marking the guest as this repository's guest =="
tart exec "${VM}" bash -euo pipefail -c "
staged=\$(mktemp)
printf 'warden-kernel-guest-1\\n' > \"\${staged}\"
sudo install -o root -m 0644 \"\${staged}\" /etc/warden-guest
rm -f \"\${staged}\"
echo \"marker: \$(stat -f '%Su %Lp' /etc/warden-guest) \$(cat /etc/warden-guest)\"
"

echo "== sandbox-exec answers in the guest =="
tart exec "${VM}" bash -c "
printf '(version 1)(deny default)(allow process-exec)(allow file-read*)(allow sysctl-read)\n' \
  > /tmp/warden-probe.sb
sandbox-exec -f /tmp/warden-probe.sb /usr/bin/true && echo sandbox-exec-ok
rm -f /tmp/warden-probe.sb
"

echo "provisioned ${VM}"
