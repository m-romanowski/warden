#!/bin/bash
# Gradle-free harness of OwnAddressRowNamespaceEnforcementTest: runs one scenario of the own-address row's real
# scripts against a stub tree, a stub gradlew, a stub rule and listener, and a stub java for TwoRunVerdict.
# Usage: bash own-address-row-harness.sh SCENARIO SCRATCH SCRIPTS JAVA CLASSPATH
#   SCRATCH    an empty directory of the calling user, not under /tmp, which the harness writes only into
#   SCRIPTS    the directory holding own-address-row.pl, own-address-ns.pl and own-address-setup.sh
# Everything after the preparation runs in one outer mount, network and pid namespace (sudo -n unshare), where the
# harness mounts tmpfs stand-ins on /tmp, /var/crash, /run/lock and /var/lib/warden/sessions (holding one fake host
# id), a root-owned stub helper carrying the installed helper's contract line over its path, and a stand-in
# AppArmor profiles list over the kernel's. The real store, helper, profiles, /tmp, /var/crash, /run/lock and the
# host's network and processes are never touched. It prints result lines KEY=VALUE, row.log lines as "log: ...",
# and "VOID: ..." when a scenario could not show what it is for.
set -u
FAKE=0123456789abcdef0123456789abcdef
FAKE2=fedcba9876543210fedcba9876543210
NEW=00112233445566778899aabbccddeeff
STORE=/var/lib/warden/sessions
HELPER=/usr/local/sbin/warden-apparmor-policy
PROFILES=/sys/kernel/security/apparmor/profiles
cs() { local up rest; read -r up rest < /proc/uptime; echo "${up/./}"; }

if [[ "${1:-}" != --outer && "${1:-}" != --user ]]; then
  SCENARIO="$1" D="$2" SCRIPTS="$3" JAVA="$4" CP="$5"
  for t in unshare setpriv flock perl findmnt pgrep python3 ip nsenter; do
    command -v "${t}" > /dev/null || { echo "VOID: ${t} is missing"; exit 2; }
  done
  [[ -d "${STORE}" && -f "${HELPER}" && -d /var/crash && -d /run/lock && -r "${PROFILES}" ]] \
    || { echo "VOID: no store, helper, /var/crash, /run/lock or profiles list to stand in for"; exit 2; }
  mkdir -p "${D}/tree/scripts" "${D}/shared/caches/modules-2" "${D}/shared/wrapper/dists" "${D}/cache" "${D}/home" \
    "${D}/bin" "${D}/scripts" "${D}/root"
  cp "${SCRIPTS}/own-address-row.pl" "${SCRIPTS}/own-address-ns.pl" "${SCRIPTS}/own-address-setup.sh" "${D}/scripts/"
  cat > "${D}/Ask.java" <<'JAVA'
import java.lang.reflect.Method;
import java.nio.file.Path;
public class Ask {
  public static void main(String[] args) throws Exception {
    Method m = Class.forName("dev.marcinromanowski.warden.core.AppArmorSessionPolicy")
        .getDeclaredMethod("missingPrerequisite", Path.class, Path.class, Path.class);
    m.setAccessible(true);
    System.out.println("ask=" + m.invoke(null, Path.of("/var/lib/warden/sessions"),
        Path.of("/usr/local/sbin/warden-apparmor-policy"), Path.of("/var/lib/warden/policy")));
  }
}
JAVA
  cat > "${D}/tree/gradlew" <<'STUB'
#!/bin/sh
case " $* " in *" --tests "*) CALL=second ;; *) CALL=first ;; esac
RESULTS="$PWD/warden-core/build/test-results/ownAddressEnforcementGate"
mkdir -p "${RESULTS}"
echo '<testsuite name="a.O"/>' > "${RESULTS}/TEST-${CALL}.xml"
ID=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
sudo -n /usr/local/sbin/warden-apparmor-policy load "${ID}" < /dev/null
mkdir "/var/lib/warden/sessions/${ID}"
echo "session ${ID}" >> "${STUB_INFO}"
if [ -n "${STUB_DIRONLY:-}" ]; then
  DIRONLY=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
  mkdir "/var/lib/warden/sessions/${DIRONLY}"
  echo "dironly ${DIRONLY}" >> "${STUB_INFO}"
fi
[ -n "${STUB_FAKE2:-}" ] && mkdir -p "/var/lib/warden/sessions/${STUB_FAKE2}"
[ -n "${STUB_NEW:-}" ] && [ "${CALL}" = second ] && sudo -n /bin/sh -c "echo 'warden-sandbox-${STUB_NEW} (enforce)' >> /sys/kernel/security/apparmor/profiles"
[ -n "${STUB_CRASH:-}" ] && echo "stand-in report" > /var/crash/own-address-row-stand-in.crash
if [ -n "${STUB_ASK:-}" ]; then (cd "${STUB_D}" && "${STUB_JAVA}" -cp "${STUB_CP}" Ask.java 2>&1 | tail -1) >> "${STUB_INFO}"; fi
if [ "${CALL}" = first ] && [ -n "${STUB_SHORT:-}" ]; then
  setsid sh -c 'sleep 1' own-address-row-short-leftover < /dev/null > /dev/null 2>&1 &
  echo "short leftover started" >> "${STUB_INFO}"
fi
if [ "${CALL}" = first ] && [ -n "${STUB_LONG:-}" ]; then
  setsid sh -c 'sleep 60' own-address-row-long-leftover < /dev/null > /dev/null 2>&1 &
fi
if [ "${CALL}" = first ] && [ -n "${STUB_FORGE_LINE:-}" ]; then
  perl -e '$SIG{TERM} = "IGNORE"; exec { "/bin/sleep" } "sleep\nwarden left session forged-line", "300"' < /dev/null > /dev/null 2>&1 &
fi
sees=0; ip -br addr 2> /dev/null | grep -q '192\.0\.2\.10' && sees=1
canary=0; [ "${ROW_CANARY:-}" = "$(printf 'a b\nc')" ] && canary=1
fake=0; [ -e "/var/lib/warden/sessions/${STUB_HOST_FAKE}" ] && fake=1
echo "stub: call=${CALL} groups=$(id -G) umask=$(umask) lockfds=$(ls -l /proc/$$/fd 2>/dev/null | grep -c /run/lock/warden-own-address-row/) storefds=$(ls -l /proc/$$/fd 2>/dev/null | grep -c -- '-> /var/lib/warden/sessions$') store=$(stat -f -c %T /var/lib/warden/sessions)/$(stat -c '%a %u' /var/lib/warden/sessions) fake=${fake} sigign=$(awk '/^SigIgn/{print $2}' /proc/$$/status) sigblk=$(awk '/^SigBlk/{print $2}' /proc/$$/status) sees192=${sees} canary=${canary}" >> "${STUB_INFO}"
KEEP=""
[ -n "${STUB_LEAK:-}" ] && [ "${CALL}" = second ] && KEEP=1
if [ -n "${STUB_RECLAIM:-}" ] && [ "${CALL}" = first ]; then
  KEEP=1
  echo "${ID}" > "${STUB_D}/first-id"
  sudo -n /bin/sh -c "echo 'warden-sandbox-${ID} (enforce)' >> /sys/kernel/security/apparmor/profiles"
fi
if [ -n "${STUB_RECLAIM:-}" ] && [ "${CALL}" = second ]; then
  FIRST=$(cat "${STUB_D}/first-id")
  sudo -n /usr/local/sbin/warden-apparmor-policy unload "${FIRST}" < /dev/null
  rmdir "/var/lib/warden/sessions/${FIRST}"
  sudo -n /bin/sh -c ': > /sys/kernel/security/apparmor/profiles'
fi
if [ -z "${KEEP}" ]; then
  sudo -n /usr/local/sbin/warden-apparmor-policy unload "${ID}" < /dev/null
  rmdir "/var/lib/warden/sessions/${ID}"
fi
if [ -n "${STUB_LOCKFILES:-}" ] && [ "${CALL}" = second ]; then
  : > "/var/lib/warden/sessions/${ID}.lock"
  : > "/var/lib/warden/sessions/${ID}.owner"
fi
[ -n "${STUB_QUICK:-}" ] && exit 0
[ -e "${STUB_D}/quick-now" ] && exit 0
if [ -n "${STUB_TERMLOG:-}" ]; then
  trap 'echo term >> "${STUB_D}/termlog"; exit 0' TERM
else
  trap "" TERM
fi
while :; do
  cut -d" " -f1 /proc/uptime > "${STUB_ALIVE}"
  [ -e "${STUB_D}/quick-now" ] && exit 0
  sleep 0.2
done
STUB
  cat > "${D}/tree/scripts/own-address-rule.sh" <<'RULE'
#!/usr/bin/perl
use strict;
use warnings;
open(my $at, '>', "$ENV{STUB_D}/at-rule") or die;
print $at `pgrep -c -f own-address-row-short-leftover`;
close($at);
my ($lockfds, $storefds) = (0, 0);
opendir(my $fds, '/proc/self/fd') or die;
for my $fd (readdir($fds)) {
  my $target = readlink("/proc/self/fd/$fd") // next;
  $lockfds++ if index($target, '/run/lock/warden-own-address-row/') >= 0;
  $storefds++ if $target eq '/var/lib/warden/sessions';
}
closedir($fds);
open(my $info, '>>', $ENV{STUB_INFO}) or die;
printf $info "rule: lockfds=%d storefds=%d umask=%04o\n", $lockfds, $storefds, umask();
close($info);
open(STDOUT, '>', "$ENV{STUB_D}/rule-status") or die;
exec { '/usr/bin/cat' } 'cat', '/proc/self/status';
die;
RULE
  printf 'import sys, time\nopen(sys.argv[2], "a").write("listening port=%%s\\n" %% sys.argv[1])\ntime.sleep(600)\n' \
    > "${D}/tree/scripts/own-address-listener.py"
  printf '#!/bin/sh\ncase " $* " in *kernel-guard.jar*) echo "stand-in verdict ${STUB_VERDICT:-0}"; exit "${STUB_VERDICT:-0}" ;; esac\nexec "%s" "$@"\n' \
    "${JAVA}" > "${D}/bin/java"
  printf '#!/bin/sh\necho "$(cut -d" " -f1 /proc/uptime) $*" >> %s/helper.log\nexit 0\n' "${D}" > "${D}/stub-helper"
  chmod 0755 "${D}/tree/gradlew" "${D}/tree/scripts/own-address-rule.sh" "${D}/stub-helper" "${D}/bin/java"
  : > "${D}/helper.log"
  : > "${D}/stub-info.txt"
  sudo -n unshare --mount --net --pid --fork --mount-proc --propagation private -- \
    /bin/bash "$0" --outer "${D}" "$(id -u)" "$(id -g)" "${SCENARIO}" "${CP}" "${JAVA}"
  echo "outer-exit=$?"
  exit 0
fi

if [[ "$1" == --outer ]]; then
  D="$2" U="$3" G="$4" SCENARIO="$5" CP="$6" JAVA="$7"
  set -e
  for m in /tmp /var/crash /run/lock; do
    mount -t tmpfs -o mode=1777 tmpfs "${m}"
    [[ "$(findmnt -n -o FSTYPE --mountpoint "${m}" | tail -1)" == tmpfs ]]
  done
  mount -t tmpfs -o "mode=0700,uid=${U},gid=${G}" tmpfs "${STORE}"
  mount -t tmpfs -o mode=0755 tmpfs "${D}/root"
  contract="$(grep -m1 'warden-policy-helper-contract:' "${HELPER}")"
  [[ -n "${contract}" ]]
  { echo '#!/bin/sh'; echo "${contract}"; tail -n +2 "${D}/stub-helper"; } > "${D}/root/helper"
  chmod 0755 "${D}/root/helper"
  mount --bind "${D}/root/helper" "${HELPER}"
  if [[ "${SCENARIO}" == L20 ]]; then
    echo "warden-bwrap-${FAKE2} (enforce)" > "${D}/root/profiles"
  else
    : > "${D}/root/profiles"
  fi
  chmod 0644 "${D}/root/profiles"
  mount --bind "${D}/root/profiles" "${PROFILES}"
  setpriv --reuid="${U}" --regid="${G}" --init-groups -- mkdir "${STORE}/${FAKE}"
  ip link set lo up
  "${HELPER}" control
  grep -q ' control$' "${D}/helper.log"
  : > "${D}/helper.log"
  set +e
  echo "outer: stub helper is $(stat -c '%U %a' "${HELPER}"), stand-in store holds $(ls -A "${STORE}")"
  if [[ "${SCENARIO}" == L10 ]]; then
    sleep 300 &
    canary=$!
    { printf '0022\0%s\0PATH=/usr/bin:/bin\0\0' "${G}"; sleep 8; } \
      | perl "${D}/scripts/own-address-ns.pl" holder "${D}/tree" "${D}/run-L10" "${D}/home" "${D}/shared/caches" 1 1 \
        > "${D}/l10.txt" 2>&1
    echo "guard-exit=$?"
    sed 's/^/log: /' "${D}/l10.txt"
    echo "canary-alive=$(kill -0 "${canary}" 2> /dev/null && echo 1 || echo 0)"
    exit 0
  fi
  groups=(--init-groups)
  [[ "${SCENARIO}" == L6 ]] && groups=(--groups "${G}")
  env -i PATH="${D}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" HOME="${D}/home" LANG=C.UTF-8 \
    STUB_JAVA="${JAVA}" STUB_CP="${CP}" setpriv --reuid="${U}" --regid="${G}" "${groups[@]}" -- \
    /bin/bash "$0" --user "${D}" "${SCENARIO}"
  echo "outer-crash=$(ls -A /var/crash | wc -l)"
  echo "outer-store=$(ls -A "${STORE}" | tr '\n' ' ')"
  echo "outer-has-setup=$(ip -br addr | grep -c '192\.0\.2\.10')"
  exit 0
fi

D="$2" SCENARIO="$3"
umask 0027
LOCK="/run/lock/warden-own-address-row/$(id -u).lock"
RUNS="${D}/tree/build/own-address-row/runs"
export GRADLE_USER_HOME="${D}/shared" XDG_CACHE_HOME="${D}/cache"
export OWN_ADDRESS_ROW_GRACE=3 OWN_ADDRESS_ROW_SETTLE=2 OWN_ADDRESS_ROW_LOCK_WAIT=30
export STUB_INFO="${D}/stub-info.txt" STUB_D="${D}" STUB_HOST_FAKE="${FAKE}"
ROW="${D}/scripts/own-address-row.pl"
echo "uid=$(id -u)"
row() { STUB_ALIVE="$1" STUB_QUICK="${2:-}" perl "${ROW}" "${D}/tree" > "${D}/r-out.txt" 2>&1; }
latest() { ls -td "${RUNS}"/*/ 2> /dev/null | head -1; }
settled() {
  local i
  for i in $(seq 1 400); do
    if sudo -n flock -n "${LOCK}" true && [[ -z "$(pgrep -f -- "${D}/tree")" ]]; then
      echo "settled=1"
      return
    fi
    sleep 0.1
  done
  echo "settled=0"
}
r_of() { local r; r="$(pgrep -P "$1" -x perl)"; echo "${r:-$1}"; }
family() { pgrep -f -- "${D}/tree" | wc -l; }
chain() {
  R="$(r_of "$1")"
  S="$(pgrep -P "${R}" -x sudo)"; F=""; UN=""; H=""
  [[ -n "${S}" ]] && F="$(pgrep -P "${S}" -x flock)"
  [[ -n "${F}" ]] && UN="$(pgrep -P "${F}" -x unshare)"
  [[ -n "${UN}" ]] && H="$(pgrep -P "${UN}")"
}
await_alive() {
  local i
  for i in $(seq 1 300); do [[ -s "$1" ]] && return 0; sleep 0.1; done
  echo "VOID: the stub never started"
  return 1
}
show() {
  echo "r-exit=$1"
  sed 's/^/r-out: /' "${D}/r-out.txt"
  sed 's/^/log: /' "$(latest)row.log" 2> /dev/null
  echo "helper=$(tr '\n' ';' < "${D}/helper.log")"
  sed 's/^/info: /' "${STUB_INFO}"
  if [[ -e "${D}/rule-status" ]]; then
    echo "rule-status: sigblk=$(awk '/^SigBlk/{print $2}' "${D}/rule-status") sigign=$(awk '/^SigIgn/{print $2}' "${D}/rule-status")"
  fi
}

case "${SCENARIO}" in
  P0)
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    STUB_VERDICT=3 row "${D}/alive" 1; echo "verdict3-exit=$?"
    STUB_VERDICT=1 row "${D}/alive" 1; echo "verdict1-exit=$?"
    settled
    ;;
  L1-KILL | L1-TERM | L1-IO)
    STUB_TERMLOG=1 row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    chain "${RW}"
    echo "family-before=$(family)"
    kill "-${SCENARIO#L1-}" "${R}"
    wait "${RW}"; e=$?
    settled
    echo "termlogged=$(grep -c term "${D}/termlog" 2> /dev/null || echo 0)"
    show "${e}"
    ;;
  L2)
    row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    chain "${RW}"
    echo "family-before=$(family)"
    [[ -n "${UN}" ]] || echo "VOID: no unshare found below flock"
    sudo -n kill -KILL "${UN}"
    wait "${RW}"
    echo "family-at-return=$(family)"
    settled
    ;;
  L3 | L11 | L18)
    [[ "${SCENARIO}" == L18 ]] && export STUB_ASK=1
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L4)
    STUB_SHORT=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    echo "at-rule=$(cat "${D}/at-rule" 2> /dev/null || echo none)"
    ;;
  L5)
    STUB_LONG=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L6)
    umask 0002
    perl -MPOSIX -e '$SIG{INT} = $SIG{QUIT} = "IGNORE"; POSIX::sigprocmask(POSIX::SIG_BLOCK(), POSIX::SigSet->new(POSIX::SIGUSR1()));
      exec { $ARGV[0] } @ARGV' env ROW_CANARY="$(printf 'a b\nc')" STUB_QUICK=1 STUB_ALIVE="${D}/alive" \
      perl "${ROW}" "${D}/tree" > "${D}/r-out.txt" 2>&1; e=$?
    echo "db-groups=$(id -G "$(id -un)")"
    echo "caller-groups=$(id -G)"
    settled; show "${e}"
    ;;
  L6-SUPP)
    [[ "$(id -G | wc -w)" -gt 1 ]] || echo "VOID: the caller holds no supplementary group"
    echo "caller-groups=$(id -G)"
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L7)
    mkdir -p "${D}/tree/warden-core/build/test-results/ownAddressEnforcementGate"
    echo '<testsuite name="a.Stale"/>' > "${D}/tree/warden-core/build/test-results/ownAddressEnforcementGate/TEST-stale.xml"
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    echo "first=$(ls "$(latest)first" | tr '\n' ' ')"
    echo "second=$(ls "$(latest)second" | tr '\n' ' ')"
    ;;
  L8)
    STUB_ALIVE="${D}/alive" nohup perl "${ROW}" "${D}/tree" > "${D}/r-out.txt" 2>&1 &
    RW=$!
    await_alive "${D}/alive" || exit 0
    echo "hup-ignored=$(( 0x$(awk '/^SigIgn/{print $2}' /proc/${RW}/status) & 1 ))"
    kill -HUP "${RW}"
    sleep 1
    echo "r-alive-after-hup=$(kill -0 "${RW}" 2> /dev/null && echo 1 || echo 0)"
    : > "${D}/quick-now"
    wait "${RW}"; e=$?
    settled; show "${e}"
    ;;
  L9)
    mkdir -p "${D}/tree2"
    cp -R "${D}/tree/." "${D}/tree2/"
    rm -f "${D}/alive" "${D}/alive2"
    row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    chain "${RW}"
    A_SUDO="${S}"
    STUB_ALIVE="${D}/alive2" STUB_QUICK=1 perl "${ROW}" "${D}/tree2" > "${D}/r2-out.txt" 2>&1 &
    RW2=$!
    for i in $(seq 1 300); do chain "${RW2}"; [[ -n "${F}" ]] && break; sleep 0.1; done
    [[ -n "${F}" ]] || echo "VOID: B's flock never started"
    sleep 0.5
    alive=0; [[ -n "${F}" && -d "/proc/${F}" ]] && alive=1
    children="$(pgrep -P "${F:-0}" | wc -l)"
    kill -0 "${F:-0}" 2> /dev/null; echo "b-poll: flock=${F} alive=${alive} children=${children} user-kill0=$?"
    echo "b-waiting=$([[ "${alive}" == 1 && "${children}" -eq 0 ]] && echo 1 || echo 0)"
    kill -TERM "${A_SUDO}"
    wait "${RW}"
    wait "${RW2}"; echo "b-exit=$?"
    last="$(cat "${D}/alive")"
    b_log="$(ls -td "${D}"/tree2/build/own-address-row/runs/*/ 2> /dev/null | head -1)row.log"
    b_start="$(grep -m1 'mounted' "${b_log}" | sed -E 's/^\[holder ([0-9.]+)\].*/\1/')"
    echo "a-last-alive=${last} b-start=${b_start}"
    echo "b-after-a=$(perl -e 'print $ARGV[1] >= $ARGV[0] ? 1 : 0' "${last}" "${b_start:-0}")"
    settled
    ;;
  L12)
    STUB_DIRONLY=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L12-REPLACED)
    cat > "${D}/scripts/own-address-setup.sh" <<'REPLACE'
#!/bin/sh
sudo -n umount /var/lib/warden/sessions
sudo -n mount -t tmpfs -o "mode=0700,uid=$(id -u),gid=$(id -g)" tmpfs /var/lib/warden/sessions
mkdir /var/lib/warden/sessions/abcdefabcdefabcdefabcdefabcdefab
REPLACE
    chmod 0755 "${D}/scripts/own-address-setup.sh"
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L12-KEPT)
    cat > "${D}/scripts/own-address-setup.sh" <<'KEEP'
#!/bin/sh
mkdir /var/lib/warden/sessions/abcdefabcdefabcdefabcdefabcdefab
KEEP
    chmod 0755 "${D}/scripts/own-address-setup.sh"
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L12-FILES)
    STUB_LOCKFILES=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L12-RECLAIMED)
    STUB_RECLAIM=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    echo "first-id=$(cat "${D}/first-id" 2> /dev/null)"
    ;;
  L12-UNREADABLE)
    printf '#!/bin/sh\nsudo -n mount -t tmpfs tmpfs /sys/kernel/security/apparmor\n' > "${D}/tree/scripts/own-address-rule.sh"
    row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L13)
    row "${D}/alive-first" 1
    settled > /dev/null
    : > "${D}/helper.log"
    : > "${STUB_INFO}"
    sudo -n flock "${LOCK}" sleep 5 &
    HOLD=$!
    sleep 0.3
    sudo -n flock -n "${LOCK}" true; [[ $? -eq 1 ]] || echo "VOID: the harness does not hold the lock"
    STUB_QUICK=1 STUB_ALIVE="${D}/alive" perl "${ROW}" "${D}/tree" > "${D}/r-out.txt" 2>&1 &
    RW=$!
    sleep 1.5
    chain "${RW}"
    started=no; [[ -n "${F}" ]] && pgrep -P "${F}" > /dev/null && started=yes
    [[ -n "${S}" && -n "${F}" && "${started}" == no ]] || echo "VOID: the chain was not waiting on the lock"
    kill -TERM "${RW}"
    wait "${RW}"; e=$?
    wait "${HOLD}"
    settled; show "${e}"
    ;;
  L14)
    row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    chain "${RW}"
    W="$(pgrep -P "${H}" -f 'own-address-ns.pl holder')"
    [[ -n "${W}" ]] || echo "VOID: no worker found"
    sudo -n kill -KILL "${W}"
    wait "${RW}"; echo "w-exit=$?"
    settled
    rm -f "${D}/alive"
    row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    chain "${RW}"
    W="$(pgrep -P "${H}" -f 'own-address-ns.pl holder')"
    CU="$(pgrep -P "${W}" -x unshare)"; CI="$(pgrep -P "${CU:-0}")"
    [[ -n "${CI}" ]] || echo "VOID: no call init found"
    : > "${D}/quick-now"
    sudo -n kill -KILL "${CI}"
    wait "${RW}"; e=$?
    rm -f "${D}/quick-now"
    echo "c-exit=${e}"
    settled; show "${e}"
    ;;
  L15)
    row "${D}/alive-first" 1
    settled > /dev/null
    : > "${D}/helper.log"
    : > "${STUB_INFO}"
    for g in "$(id -G)" "0" "$(id -g) 0" "$(id -g) x"; do
      run="${RUNS}/forge-$(cs)"
      mkdir -p "${run}/first" "${run}/second" "${D}/cache/warden-own-address-row/gradle-home"
      STUB_QUICK=1 STUB_ALIVE="${D}/alive" perl -MPOSIX -e '
        my ($tree, $run, $groups, $lock, $ns, $home, $caches) = @ARGV;
        pipe(my $read, my $write) or die;
        my $child = fork() // die;
        if ($child == 0) {
          open(STDIN, "<&", $read) or POSIX::_exit(126);
          open(STDOUT, ">", "$run/row.log") or POSIX::_exit(126);
          open(STDERR, ">&", \*STDOUT) or POSIX::_exit(126);
          POSIX::setsid();
          exec { "sudo" } "sudo", "-n", "--", "/usr/bin/flock", "-w", 30, "-E", "75", $lock, "/usr/bin/unshare", "--pid",
            "--fork", "--kill-child", "--mount-proc", "--", "/usr/bin/unshare", "--net", "--", "/usr/bin/perl", $ns,
            "holder", $tree, $run, $home, $caches, 3, 2;
          POSIX::_exit(127);
        }
        close($read);
        syswrite($write, join("\0", sprintf("%04o", umask()), $groups, map { "$_=$ENV{$_}" } sort keys %ENV) . "\0\0");
        waitpid($child, 0);
        my $s = $?;
        close($write);
        exit($s & 127 ? 128 + ($s & 127) : $s >> 8);
      ' "${D}/tree" "${run}" "${g}" "${LOCK}" "${D}/scripts/own-address-ns.pl" "${D}/cache/warden-own-address-row/gradle-home" \
        "${D}/shared/caches"
      echo "groups '${g}' exit=$? mounted=$(grep -c 'mounted' "${run}/row.log") refused=$(grep -c 'groups record names' "${run}/row.log")"
      settled > /dev/null
    done
    echo "helper=$(tr '\n' ';' < "${D}/helper.log")"
    ;;
  L16)
    STUB_CRASH=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L17)
    STUB_LEAK=1 row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L19)
    umask 0002
    row "${D}/alive" 1
    settled
    : > "${D}/helper.log"
    : > "${STUB_INFO}"
    echo "user-open=$(cat "${LOCK}" > /dev/null 2>&1 && echo yes || echo no)"
    echo "user-flock=$(flock -n "${LOCK}" true 2> /dev/null && echo yes || echo no)"
    echo "root-flock=$(sudo -n flock -n "${LOCK}" true && echo yes || echo no)"
    flock "${LOCK}" sleep 6 2> /dev/null &
    HOLD=$!
    sleep 0.3
    OWN_ADDRESS_ROW_LOCK_WAIT=2 row "${D}/alive" 1; e=$?
    kill "${HOLD}" 2> /dev/null
    wait "${HOLD}" 2> /dev/null
    settled; show "${e}"
    ;;
  L20)
    STUB_FAKE2="${FAKE2}" row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L21)
    STUB_NEW="${NEW}" row "${D}/alive" 1; e=$?
    settled; show "${e}"
    ;;
  L22)
    STUB_FORGE_LINE=1 row "${D}/alive" &
    RW=$!
    await_alive "${D}/alive" || exit 0
    sleep 0.5
    kill -TERM "$(r_of "${RW}")"
    wait "${RW}"; e=$?
    settled; show "${e}"
    ;;
  *)
    echo "VOID: unknown scenario ${SCENARIO}"
    ;;
esac
