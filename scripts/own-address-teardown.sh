#!/usr/bin/env bash
# A cleanup-only tool for a guest that still holds the host setup of the former own-address-row.sh, which added
# addresses, routes and a named network namespace ownaddr-n to the host. The own-address row no longer changes the
# host, and this script goes after one release. It removes that setup and its table-100 rule, stops the listener
# and removes its log. Exit 0 when none of it is left, 1 when something is, each named.
# See docs/real-kernel-validation.md
set -uo pipefail

LOG=/tmp/ownaddr-netns-listener.log

set -x
sudo -n ip rule del to 203.0.113.200 lookup 100 priority 100
pkill -f own-address-listener.py
sudo -n ip route del local 203.0.113.200 dev lo table 100
sudo -n ip -6 route del throw 2001:db8:8::/48
sudo -n ip -6 route del unreachable 2001:db8:7::/48
sudo -n ip route del throw 203.0.113.80/28
sudo -n ip route del unreachable 203.0.113.64/28
sudo -n ip -6 route del prohibit 2001:db8:4::/48
sudo -n ip -6 route del blackhole 2001:db8:3::/48
sudo -n ip route del prohibit 203.0.113.48/28
sudo -n ip route del blackhole 203.0.113.32/28
sudo -n ip -6 route del 64:ff9b::/96 via 2001:db8:5::2
sudo -n ip -6 route del 2001:db8:6::/64 via 2001:db8:5::2
sudo -n ip route del 203.0.113.128/25 via 203.0.113.2
sudo -n ip link del wveth0
sudo -n ip netns del ownaddr-n
sudo -n ip link del wdummy0
sudo -n ip -6 route del local 2001:db8:1::/64 dev lo
sudo -n ip route del local 198.51.100.0/24 dev lo
sudo -n ip addr del 2001:db8::10/128 dev lo
sudo -n ip addr del 192.0.2.10/32 dev lo
rm -f "${LOG}"
set +x

left=0
report() {
  local what="$1" found="$2"
  if [[ -n "${found}" ]]; then
    echo "left: ${what}: ${found}"
    left=1
  fi
}
report "addresses" "$(ip -br addr | grep -E '192\.0\.2\.10/|2001:db8::10/|2001:db8:5::|wdummy0|wveth0')"
report "local routes" "$(ip route show table local | grep -E '198\.51\.100\.0/24|203\.0\.113\.200')"
report "local IPv6 routes" "$(ip -6 route show table local | grep -E '2001:db8:1::/64')"
report "routes" "$(ip route show | grep -E '203\.0\.113\.(128/25|32/28|48/28|64/28|80/28)')"
report "IPv6 routes" "$(ip -6 route show | grep -E '2001:db8:(3|4|7|8)::/48|2001:db8:6::/64|64:ff9b::/96')"
report "table 100" "$(ip route show table 100 2>&1 | grep -E '203\.0\.113\.200')"
report "rules" "$(ip rule list | grep -E 'to 203\.0\.113\.200')"
report "network namespaces" "$(ip netns list | grep -E '^ownaddr-n')"
report "listener" "$(pgrep -af own-address-listener.py)"
report "listener log" "$(ls "${LOG}" 2> /dev/null)"
[[ "${left}" -eq 0 ]] && echo "nothing of the own-address setup is left"
exit "${left}"
