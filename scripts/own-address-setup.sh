#!/usr/bin/env bash
# The addresses, routes, veth and peer network namespace OwnAddressRefusalEnforcementTest reaches, with a listener
# in the peer namespace that runs as the calling user. own-address-ns.pl runs it as the user's first step. It refuses
# to run outside the own-address row's network namespace, so every address, route, link and namespace it adds dies
# with the row. The peer namespace has no name and is held by a root sleep in the row's pid namespace.
# Usage: own-address-setup.sh TREE
# See docs/real-kernel-validation.md
set -euo pipefail

LISTENER="$1/scripts/own-address-listener.py"
LOG=/tmp/ownaddr-netns-listener.log
user_id="$(id -u)"
group_id="$(id -g)"

if [[ -z "${OWN_ADDRESS_ROW_NETNS:-}" || "$(readlink /proc/self/ns/net)" != "${OWN_ADDRESS_ROW_NETNS}" ]] \
  || ! tr "\0" " " < /proc/1/cmdline | grep -q -- "-ns.pl holder "; then
  echo "own-address setup runs only inside the own-address row's network namespace"
  exit 1
fi
: > "${LOG}"
read -r peer < <(sudo -n unshare --net -- /bin/sh -c 'echo $$; exec sleep infinity > /dev/null 2>&1')
in_peer() {
  sudo -n nsenter -t "${peer}" -n "$@"
}

set -x
sudo -n ip addr add 192.0.2.10/32 dev lo
sudo -n ip addr add 2001:db8::10/128 dev lo
sudo -n ip route add local 198.51.100.0/24 dev lo
sudo -n ip -6 route add local 2001:db8:1::/64 dev lo
sudo -n ip link add wdummy0 type dummy
sudo -n ip addr add 192.0.2.20/32 dev wdummy0
sudo -n ip link add wveth0 type veth peer name wveth1
sudo -n ip link set wveth1 netns "${peer}"
sudo -n ip addr add 203.0.113.1/30 dev wveth0
sudo -n ip link set wveth0 up
in_peer ip addr add 203.0.113.2/30 dev wveth1
in_peer ip addr add 203.0.113.130/32 dev lo
in_peer ip addr add 203.0.113.200/32 dev lo
in_peer ip link set wveth1 up
in_peer ip link set lo up
sudo -n ip addr add 2001:db8:5::1/64 dev wveth0 nodad
in_peer ip addr add 2001:db8:5::2/64 dev wveth1 nodad
in_peer ip addr add 2001:db8:6::130/128 dev lo
in_peer ip addr add 64:ff9b::c633:6407/128 dev lo
sudo -n ip route add 203.0.113.128/25 via 203.0.113.2
sudo -n ip -6 route add 2001:db8:6::/64 via 2001:db8:5::2
sudo -n ip -6 route add 64:ff9b::/96 via 2001:db8:5::2
sudo -n ip route add blackhole 203.0.113.32/28
sudo -n ip route add prohibit 203.0.113.48/28
sudo -n ip -6 route add blackhole 2001:db8:3::/48
sudo -n ip -6 route add prohibit 2001:db8:4::/48
sudo -n ip route add unreachable 203.0.113.64/28
sudo -n ip route add throw 203.0.113.80/28
sudo -n ip -6 route add unreachable 2001:db8:7::/48
sudo -n ip -6 route add throw 2001:db8:8::/48
sudo -n ip route add local 203.0.113.200 dev lo table 100
in_peer setpriv --reuid="${user_id}" --regid="${group_id}" --init-groups \
  setsid python3 "${LISTENER}" 18080 "${LOG}" < /dev/null > /dev/null 2>&1 &
sleep 1
cat "${LOG}"
ip -br addr
ip route show table 100
