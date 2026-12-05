#!/usr/bin/env bash
# Sends 203.0.113.200 to the local route in table 100 that own-address-setup.sh added, for the second run
# of ownAddressEnforcementGate. own-address-teardown.sh removes it.
# See docs/real-kernel-validation.md
set -euo pipefail

set -x
sudo -n ip rule add to 203.0.113.200 lookup 100 priority 100
ip rule list
