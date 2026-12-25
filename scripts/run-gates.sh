#!/usr/bin/env bash
# Runs every gate task of the tree this script sits in, one at a time and in the order Gradle lists them,
# on this machine, then judges the run. On Linux it counts warden's AppArmor profiles and session entries
# before the first gate and after each, because a later gate's sweep reclaims what an earlier one leaked.
# Exit 0 when every case passed and nothing leaked, 1 when a case failed, Gradle failed or a gate leaked,
# 2 when this is no guest platform, when the guest holds warden state from an earlier run or when that
# state cannot be counted, or on macOS when the payloads its kernel tests run could not be installed,
# 3 when a kernel class was reported by no gate, executed none of its tests on the platform it is meant
# for or is meant for no guest platform, or when nothing executed at all.
# On Linux it then runs own-address-row.pl, the gate that needs its own setup, and exits with its status when the
# verdict passed. Every Gradle call runs without a daemon.
# Usage: run-gates.sh [--offline], which passes --offline to every Gradle call.
# See docs/real-kernel-validation.md
set -uo pipefail

TREE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="${TREE}/build/run-gates/gradle.log"
VERDICT_JAR="${TREE}/build-logic/kernel-guard/build/libs/kernel-guard.jar"
cd "${TREE}" || exit 1

gradle_flags=(--console=plain --no-daemon)
row_flags=()
for argument in "$@"; do
  case "${argument}" in
    --offline)
      gradle_flags+=(--offline)
      row_flags+=(--offline)
      ;;
    *)
      echo "usage: run-gates.sh [--offline]"
      exit 2
      ;;
  esac
done

case "$(uname -s)" in
  Linux) platform=LINUX ;;
  Darwin) platform=MAC ;;
  *)
    echo "$(uname -s) is no guest platform"
    exit 2
    ;;
esac

quote_each() {
  local entry
  while IFS= read -r -d '' entry; do
    printf '%q\n' "${entry}"
  done
}

list_session_entries() {
  sudo find /var/lib/warden/sessions -mindepth 1 -maxdepth 1 -printf '%f\0' | quote_each
}

list_policy_leftovers() {
  sudo find /var/lib/warden/policy -mindepth 1 -maxdepth 1 \( -name 'session.*' -o -name '*.origin' \) -printf '%f\0' | quote_each
}

orphans_of() {
  local entry
  while read -r entry; do
    if [[ "${entry}" == session.* ]]; then
      echo "${entry}"
    elif [[ "${entry}" =~ ^([0-9a-f]{32})\.origin$ ]] && ! grep -q -- "-${BASH_REMATCH[1]}\$" <<< "$2"; then
      echo "${entry}"
    fi
  done <<< "$1"
}

count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi
}

if [[ "$(uname -s)" == "Linux" ]]; then
  if ! leftover_profiles="$(sudo aa-status --json 2> /dev/null \
    | python3 -c "import json,sys; print('\n'.join(sorted(p for p in json.load(sys.stdin).get('profiles', {}) if 'warden' in p)))" 2> /dev/null)"; then
    echo "sudo aa-status --json gave no profile list, so this run could not tell a leak of its own from a"
    echo "leftover. No gate ran."
    exit 2
  fi
  if ! leftover_sessions="$(list_session_entries)"; then
    echo "/var/lib/warden/sessions could not be listed, so this run could not tell a leak of its own from a"
    echo "leftover. No gate ran."
    exit 2
  fi
  if ! policy_entries="$(list_policy_leftovers)"; then
    echo "/var/lib/warden/policy could not be listed, so this run could not tell a leak of its own from a"
    echo "leftover. No gate ran."
    exit 2
  fi
  leftover_policy="$(orphans_of "${policy_entries}" "${leftover_profiles}")"
  if [[ -n "${leftover_profiles}" || -n "${leftover_sessions}" || -n "${leftover_policy}" ]]; then
    echo "this guest holds warden state from an earlier run, so a count after a gate could not tell a leak"
    echo "of this run from it. No gate ran."
    while read -r profile; do [[ -z "${profile}" ]] || printf '  profile %q\n' "${profile}"; done <<< "${leftover_profiles}"
    while read -r entry; do
      [[ -z "${entry}" ]] || echo "  session /var/lib/warden/sessions/${entry}"
    done <<< "${leftover_sessions}"
    while read -r entry; do
      [[ -z "${entry}" ]] || echo "  policy /var/lib/warden/policy/${entry}"
    done <<< "${leftover_policy}"
    echo "Reclaim each through the policy helper, which unloads a session's profiles, then run this again."
    echo "An unload that answers 75 found a live task of that session: end the carrier first, then run it again:"
    while read -r entry; do
      if [[ -z "${entry}" ]]; then
        continue
      elif [[ "${entry}" =~ ^[0-9a-f]{32}$ ]]; then
        echo "  sudo /usr/local/sbin/warden-apparmor-policy unload ${entry} && sudo rm -rf /var/lib/warden/sessions/${entry}"
      else
        echo "  sudo rm -rf /var/lib/warden/sessions/${entry}"
      fi
    done <<< "${leftover_sessions}"
    { grep -oE '^warden-(bwrap|unpriv|denies|sandbox)-[0-9a-f]{32}' <<< "${leftover_profiles}" | grep -oE '[0-9a-f]{32}$'
      grep -oE '^[0-9a-f]{32}\.origin$' <<< "${leftover_policy}" | grep -oE '^[0-9a-f]{32}'; } | sort -u \
      | while read -r id; do
        grep -qx "${id}" <<< "${leftover_sessions}" || echo "  sudo /usr/local/sbin/warden-apparmor-policy unload ${id}"
      done
    while read -r entry; do
      [[ "${entry}" != session.* ]] || echo "  sudo rm -rf /var/lib/warden/policy/${entry}"
    done <<< "${leftover_policy}"
    exit 2
  fi
fi

mkdir -p "${TREE}/build/run-gates" || exit 1
: > "${LOG}"
if [[ "${platform}" == "MAC" ]]; then
  "${TREE}/scripts/provision-macos-test-payloads.sh" >> "${LOG}" 2>&1
  provisioned=$?
  if [[ "${provisioned}" -ne 0 ]]; then
    echo "the payloads the macOS kernel tests run could not be installed, exit ${provisioned}, see ${LOG}. No gate ran."
    exit 2
  fi
fi
gates="$(./gradlew "${gradle_flags[@]}" enforcementGate --dry-run 2>> "${LOG}" \
  | sed -n 's/^\(:[^ ]*EnforcementGate\) SKIPPED$/\1/p')"
if [[ -z "${gates}" ]]; then
  echo "no gate task listed, see ${LOG}"
  exit 1
fi

count_after() {
  local line="$1 exit=$2"
  if [[ "$(uname -s)" == "Linux" ]]; then
    profiles="$(sudo aa-status --json 2> /dev/null \
      | python3 -c "import json,sys; print(len([p for p in json.load(sys.stdin).get('profiles', {}) if 'warden' in p]))" \
        2> /dev/null)" || profiles=unreadable
    if listing="$(list_session_entries)"; then
      sessions="$(count_lines "${listing}")"
    else
      sessions=unreadable
    fi
    if entries="$(list_policy_leftovers)"; then
      work_directories="$(count_lines "$(grep '^session\.' <<< "${entries}")")"
      origins="$(count_lines "$(grep '\.origin$' <<< "${entries}")")"
    else
      work_directories=unreadable
      origins=unreadable
    fi
    line="${line} leaked-profiles=${profiles} sessions=${sessions} work-directories=${work_directories} origins=${origins}"
    [[ "${profiles}" == "0" && "${sessions}" == "0" && "${work_directories}" == "0" && "${origins}" == "0" ]] || leaked=1
  fi
  echo "${line}"
}

gradle_status=0
leaked=0
for gate in ${gates}; do
  ./gradlew "${gradle_flags[@]}" "${gate}" >> "${LOG}" 2>&1
  status=$?
  [[ "${status}" -eq 0 ]] || gradle_status=1
  count_after "${gate}" "${status}"
done

own_address_status=0
if [[ "${platform}" == "LINUX" ]]; then
  perl "${TREE}/scripts/own-address-row.pl" "${TREE}" ${row_flags[@]+"${row_flags[@]}"}
  own_address_status=$?
  count_after "scripts/own-address-row.pl" "${own_address_status}"
fi

echo "compile-errors=$(grep -c 'error:' "${LOG}" || true)"
echo "platform=${platform}"
java -cp "${VERDICT_JAR}" dev.marcinromanowski.warden.kernelguard.GateVerdict "${TREE}" "${platform}" "${gradle_status}"
verdict=$?
if [[ "${verdict}" -ne 0 ]]; then
  exit "${verdict}"
fi
if [[ "${own_address_status}" -ne 0 ]]; then
  exit "${own_address_status}"
fi
if [[ "${leaked}" -ne 0 ]]; then
  echo "a gate left a warden profile or session behind, or the count after it could not be taken"
  exit 1
fi
exit 0
