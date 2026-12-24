#!/bin/sh
# One-time, root-owned install step for warden's Linux AppArmor and bwrap sandboxing.
# See docs/linux-apparmor-policy.md
set -e

STATE_DIRECTORY="/var/lib/warden"
SESSIONS_DIRECTORY="$STATE_DIRECTORY/sessions"
POLICY_DIRECTORY="$STATE_DIRECTORY/policy"
HELPER_PATH="/usr/local/sbin/warden-apparmor-policy"
SUDOERS_FILE="/etc/sudoers.d/warden-apparmor"
PARSER="/usr/sbin/apparmor_parser"
LOADED_PROFILES="/sys/kernel/security/apparmor/profiles"

DAEMON_USER="${1:?usage: $0 <daemon-user>}"
case "$DAEMON_USER" in
  *[!A-Za-z0-9._-]* | -*) echo "refusing unsafe daemon user name: $DAEMON_USER" >&2; exit 64 ;;
esac
id -u "$DAEMON_USER" > /dev/null 2>&1 || { echo "no such user: $DAEMON_USER" >&2; exit 64; }
DAEMON_UID=$(id -u "$DAEMON_USER")
DAEMON_GID=$(id -g "$DAEMON_USER")

if ! /usr/bin/perl -MTime::HiRes -MPOSIX -MFcntl -e 1 2> /dev/null; then
  echo "the policy helper decides in /usr/bin/perl with Time::HiRes, POSIX and Fcntl, and this machine has no such perl" >&2
  exit 69
fi
# Without systemd-run an unload from outside the initial pid namespace keeps every session it did not launch.
SYSTEMD_RUN=""
if [ -x /usr/bin/systemd-run ]; then
  SYSTEMD_RUN="/usr/bin/systemd-run"
fi

sudo install -d -m 0755 -o root -g root "$STATE_DIRECTORY"
sudo install -d -m 0700 -o "$DAEMON_USER" "$SESSIONS_DIRECTORY"
sudo install -d -m 0700 -o root -g root "$POLICY_DIRECTORY"
sudo install -d -m 0700 -o root -g root "$POLICY_DIRECTORY/locks"

STAGED_HELPER=$(mktemp)
trap 'rm -f "$STAGED_HELPER" "${STAGED_SUDOERS:-}"' EXIT INT TERM

cat > "$STAGED_HELPER" <<HELPER
#!/bin/sh
# warden-policy-helper-contract: 7
#
# Installed by warden's install-apparmor-policy.sh. Root-owned, and the single command warden's
# daemon user may run as root.
#
# The contract line above is what the library checks before it launches anything, because the
# helper on disk is a copy taken at install time and nothing else about it says which release wrote
# it. Bump it whenever a change here makes an older helper refuse a body this release now emits,
# and add the new number to POLICY_HELPER_CONTRACTS in AppArmorSessionPolicy. Contract 2 is the
# include allowlist admitting <abstractions/ssl_certs>: a machine still running contract 1 refuses
# every session launch of this release, with this script's own wording as the only clue.
#
# Contract 7 takes the denies first and the grants behind the marker line, so a body that is cut on the
# way is refused or grants less. A contract 6 helper wants them the other way round and refuses the body.
# The denies half holds only what the caller's rules cause and may be empty, and warden's own denies stand
# among the grants.
#
# Contract 6 loads the session's policy in two profiles. warden-sandbox-<id> holds what is granted and
# warden-denies-<id> allows everything and holds every deny, because compiling the denies against the
# broad grants inside one profile took minutes for a long deny list. The body carries both halves,
# parted by one marker line. A contract 5 helper would read the marker as a comment and load one
# profile that means the same, and its transition would not name the fourth.
#
# Contract 5 loads with -a, so a loaded name is never replaced, and records the pid namespace of
# the load beside the session. Its unload removes a session's profiles only when no task carrying one
# of them is alive, whichever pid namespace asks, and answers 75 when one is and 77 when it cannot
# tell. See docs/linux-apparmor-policy.md.
#
# Contract 4 adds the "dump" action, which prints the policy without loading it, so a test can
# assert on the clauses this script emits instead of on its own source text.
#
# Contract 3 moved where the session profile joins the stack. It used to join at target-shell, which
# is the bridge entrypoint, so warden's own plumbing ran under the caller's rules and a caller deny
# over a path the plumbing opens broke every launch - measured for /dev/null, for a glob reaching
# sleep, for the library tree the in-sandbox loader uses (SIGSEGV with an empty log) and for the TLS
# trust store. It now joins at payload-shell, a second per-session copy of the shell that nothing
# but the entrypoint's last line execs, so the plumbing runs under the two confinement profiles
# alone. A contract 2 helper still stacks at target-shell and silently puts the caller's rules back
# over the plumbing, which is why this is a contract bump rather than a quiet fix.
#
# It accepts no path and no policy text that could name a profile. The one argument is a session id,
# and every profile header - names, flags and the bwrap attachment - is written here. What the
# daemon supplies is the rule bodies of warden-sandbox-<id> and warden-denies-<id>, profiles with no
# attachment specification, which therefore attach to no executable on the machine and replace
# nothing the distribution ships.
#
# That bound rests on one invariant: a body containing no brace cannot close the block this script
# opened, so every "{" and "}" in the file handed to the parser is one written here, and so is every
# profile declaration between them. The single-file include allowlist is the other half of it - an
# include is textual, so a wider allowlist would be a way to bring in a brace without writing one.
# apparmor_parser -N over the assembled file is the backstop that would catch a profile declared by
# any route this reasoning missed, and it is checked against the exact four names expected.
#
# -N is a backstop and not the boundary, because it reports a profile's name and not its attachment:
# "profile warden-sandbox-<id> /usr/sbin/sshd { }" prints only the name while confining sshd.
set -e

# Every command below is run as root by name. sudo preserves the invoking user's PATH on a machine
# whose sudoers sets no secure_path, and the daemon user would then choose which "mktemp" root runs.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

SESSIONS_DIRECTORY="$SESSIONS_DIRECTORY"
POLICY_DIRECTORY="$POLICY_DIRECTORY"
HELPER_PATH="$HELPER_PATH"
PARSER="$PARSER"
LOADED_PROFILES="$LOADED_PROFILES"
SYSTEMD_RUN="$SYSTEMD_RUN"
DAEMON_UID="$DAEMON_UID"
DAEMON_GID="$DAEMON_GID"
HELPER
cat >> "$STAGED_HELPER" <<'HELPER'
MAXIMUM_BODY_BYTES=1048576

ACTION="${1:-}"
SESSION_ID="${2:-}"
DEADLINE_MS="${3:-}"

refuse() {
  echo "$1" >&2
  exit 64
}

case "$SESSION_ID" in
  *[!0-9a-f]* | "") refuse "session id must be 32 lowercase hex characters" ;;
esac
[ "${#SESSION_ID}" -eq 32 ] || refuse "session id must be 32 lowercase hex characters"
case "$DEADLINE_MS" in
  *[!0-9]*) refuse "the deadline must be a whole number of milliseconds" ;;
esac
if [ "$ACTION" = unload-initial ] && [ -z "$DEADLINE_MS" ]; then
  refuse "unload-initial needs a deadline"
fi

BWRAP_PROFILE="warden-bwrap-$SESSION_ID"
UNPRIVILEGED_PROFILE="warden-unpriv-$SESSION_ID"
DENIES_PROFILE="warden-denies-$SESSION_ID"
SESSION_PROFILE="warden-sandbox-$SESSION_ID"
# Both transitions below read it from here, so neither can name fewer than the four.
PAYLOAD_STACK="$BWRAP_PROFILE//&$DENIES_PROFILE//&$SESSION_PROFILE//&$UNPRIVILEGED_PROFILE"
SESSION_ROOT="$SESSIONS_DIRECTORY/$SESSION_ID"

umask 077
WORK_DIRECTORY=$(mktemp -d "$POLICY_DIRECTORY/session.XXXXXXXX")
trap 'rm -rf "$WORK_DIRECTORY"' EXIT
trap 'rm -rf "$WORK_DIRECTORY"; exit 129' HUP
trap 'rm -rf "$WORK_DIRECTORY"; exit 130' INT
trap 'rm -rf "$WORK_DIRECTORY"; exit 141' PIPE
trap 'rm -rf "$WORK_DIRECTORY"; exit 143' TERM
POLICY_FILE="$WORK_DIRECTORY/policy"

# The two confinement profiles carry no caller policy at all: they let an unprivileged bwrap build a
# user namespace on a kernel that restricts that to confined processes, and hand the payload on. The
# stacked peer label the kernel renders is component-sorted, which for the four names is bwrap,
# denies, sandbox, unpriv.
write_policy() {
  BODY_FILE="$WORK_DIRECTORY/body"
  head -c $((MAXIMUM_BODY_BYTES + 1)) > "$BODY_FILE"
  [ "$(wc -c < "$BODY_FILE")" -le "$MAXIMUM_BODY_BYTES" ] || refuse "session profile body is too large"
  if LC_ALL=C grep -q '[{}]' "$BODY_FILE"; then
    refuse "session profile body must contain no brace"
  fi
  # Each abstraction by name, not a pattern over a directory this script does not own. An abstraction
  # can declare a profile of its own, braces and all, so an allowlist shaped like "abstractions/*"
  # hands the body a way to bring in both without writing either. Naming the exact files warden emits
  # is what makes the no-brace invariant above true rather than merely usually true.
  #
  # ssl_certs is the second, and it is here because the generator started emitting it and this list
  # did not follow: measured against a real kernel, every session launch on Linux was refused at this
  # line, and warden's own AppArmor enforcement suite failed thirty cases with this refusal as the
  # message. Naming a second file costs the allowlist nothing that naming one did not already cost,
  # because the bound on what either file may itself declare is the -N check below and not the count.
  #
  # Which abstractions those are belongs to the distribution, and this project has measured one:
  # asked file by file, apparmor_parser -N names seven of the ones Ubuntu 26.04 ships, and the
  # directory holding three of them is an eighth spelling that declares the same profiles. That is a
  # limit on the survey and not on this allowlist, which names one file and reads the same everywhere. What that one file
  # itself contains belongs to the distribution too, and is bounded by the -N check below rather than
  # by a survey: -N reads through an include and names what the included file declares, so an
  # <abstractions/base> that grew a profile declaration would refuse the launch rather than load it.
  #
  # Matched at a token boundary, because "include" is also an ordinary path component: /usr/include
  # appears in real rule sets, and an unanchored search refused every launch that mentioned it.
  # Anchoring to the start of a line is not enough the other way either - apparmor honours an
  # include after a rule on the same line, measured.
  if LC_ALL=C grep -oE '(^|[[:space:]]|#)include.*' "$BODY_FILE" \
      | LC_ALL=C sed -E 's/^[[:space:]#]+//' \
      | LC_ALL=C grep -qvE '^include[[:space:]]*<abstractions/(base|ssl_certs)>[[:space:]]*$'; then
    refuse "session profile body may include nothing but <abstractions/base> and <abstractions/ssl_certs>"
  fi

  # The denies come first, so a body cut anywhere before its grants lost the line that parts the two or
  # grants no path, and either is refused. The denies half may hold nothing but path clauses that refuse
  # or carve an exception. It is empty for a caller whose rules cause neither.
  GRANTS_FILE="$WORK_DIRECTORY/grants"
  DENIES_FILE="$WORK_DIRECTORY/denies"
  if [ "$(LC_ALL=C grep -cxF '# warden-policy-grants' "$BODY_FILE")" -ne 1 ]; then
    refuse "session profile body must hold the line that parts its two halves exactly once"
  fi
  LC_ALL=C sed '/^# warden-policy-grants$/,$d' "$BODY_FILE" > "$DENIES_FILE"
  LC_ALL=C sed -e '/^# warden-policy-grants$/,$!d' -e '/^# warden-policy-grants$/d' "$BODY_FILE" > "$GRANTS_FILE"
  if ! LC_ALL=C grep -qE "^  (allow |priority=1 allow )?$CLAUSE_PATH $GRANTED_LETTERS,( #.*)?\$" "$GRANTS_FILE"; then
    refuse "the grants half grants no path"
  fi
  if LC_ALL=C grep -qvE "^  ((deny|priority=2 deny) $CLAUSE_PATH [mrwlkx]+|priority=1 allow $CLAUSE_PATH $GRANTED_LETTERS),( #.*)?\$" \
      "$DENIES_FILE" || LC_ALL=C grep -q '#.*include' "$DENIES_FILE"; then
    refuse "the denies half may hold nothing but one deny or one exception over a path on each line"
  fi

  {
    printf '#include <tunables/global>\n\n'
    printf 'profile %s %s/tools/bwrap flags=(attach_disconnected,mediate_deleted) {\n' \
      "$BWRAP_PROFILE" "$SESSION_ROOT"
    printf '  allow capability,\n'
    printf '%s' "$NAMESPACE_SETUP_ALLOWANCES"
    printf '  allow pix /** -> &%s//&%s,\n' "$BWRAP_PROFILE" "$UNPRIVILEGED_PROFILE"
    printf '  px %s/session/payload-shell -> %s,\n' "$SESSION_ROOT" "$PAYLOAD_STACK"
    printf '}\n\n'
    printf 'profile %s flags=(attach_disconnected,mediate_deleted) {\n' "$UNPRIVILEGED_PROFILE"
    printf '%s' "$NAMESPACE_SETUP_ALLOWANCES"
    printf '  allow pix /** -> &%s,\n' "$UNPRIVILEGED_PROFILE"
    printf '  px %s/session/payload-shell -> %s,\n' "$SESSION_ROOT" "$PAYLOAD_STACK"
    printf '  audit deny capability,\n'
    printf '}\n\n'
    printf 'profile %s flags=(attach_disconnected) {\n' "$DENIES_PROFILE"
    printf '  allow capability,\n'
    printf '%s' "$NAMESPACE_SETUP_ALLOWANCES"
    printf '  allow ix /**,\n'
    cat "$DENIES_FILE"
    printf '}\n\n'
    printf 'profile %s flags=(attach_disconnected) {\n' "$SESSION_PROFILE"
    cat "$GRANTS_FILE"
    printf '}\n'
  } > "$POLICY_FILE"

  "$PARSER" -N "$POLICY_FILE" > "$WORK_DIRECTORY/names"
  DECLARED=$(LC_ALL=C sort < "$WORK_DIRECTORY/names")
  EXPECTED=$(printf '%s\n%s\n%s\n%s\n' "$BWRAP_PROFILE" "$DENIES_PROFILE" "$SESSION_PROFILE" "$UNPRIVILEGED_PROFILE" \
    | LC_ALL=C sort)
  [ "$DECLARED" = "$EXPECTED" ] || refuse "policy declares profiles outside this session: $DECLARED"
}

# One path as warden writes it: a letter, a digit, a wildcard or an octal escape, never a blank or a comma.
CLAUSE_PATH='/([A-Za-z0-9/._*?-]|\\[0-7]{3})*'
GRANTED_LETTERS='([mrwk]+(ix)?|ix)'

NAMESPACE_SETUP_ALLOWANCES='  allow file rwlkm /{**,},
  allow network,
  allow unix,
  allow ptrace,
  allow signal,
  allow mqueue,
  allow io_uring,
  allow userns,
  allow mount,
  allow umount,
  allow pivot_root,
  allow dbus,
'

# Everything after the argument and body checks runs in perl: the per-session lock, the scan, the
# removal and the cleanup of WORK_DIRECTORY, which the exec takes from the trap above.
decide() {
  exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/perl -e '
use strict;
use warnings;
use Fcntl qw(:DEFAULT :flock :mode F_GETLK F_WRLCK F_UNLCK);
use POSIX ();
use Time::HiRes ();

my ($ACTION, $ID, $DEADLINE, $WORK, $POLICY, $STORE, $PARSER, $PROFILES, $DAEMON_UID, $DAEMON_GID, $SYSTEMD_RUN, $HELPER) = @ARGV;
my $O_CLOEXEC = eval { Fcntl::O_CLOEXEC() } // 0x80000;
my $NS_GET_ID = 0x8008b70d;
my $INITIAL_NAMESPACE_ID = 4;
my $INITIAL_NAMESPACE_INODE = 4026531836;
my $PR_SET_PDEATHSIG = 1;
my $PR_SET_DUMPABLE = 4;
my %PRCTL = (x86_64 => 157, aarch64 => 167);
my $MINIMUM_HAND_OFF_MS = 3000;
my $LISTED = qr{^(warden-(?:bwrap|unpriv|denies|sandbox)-$ID)(?://| )};
my $CARRIER = qr{(?:^|//&)warden-(?:bwrap|unpriv|denies|sandbox)-$ID(?: |//|$)};
my $LOCK_PATH = "$POLICY/locks/$ID";
my $ORIGIN = "$POLICY/$ID.origin";
my $OWNER = $$;
my $LOCK;

sub remove_work {
  return unless $$ == $OWNER && -d $WORK;
  if (opendir(my $entries, $WORK)) {
    for my $entry (readdir $entries) {
      unlink "$WORK/$entry" unless $entry eq "." || $entry eq "..";
    }
    closedir $entries;
  }
  rmdir $WORK;
}
END { remove_work() }
$SIG{TERM} = sub { remove_work(); POSIX::_exit(143) };
$SIG{INT} = sub { remove_work(); POSIX::_exit(130) };
$SIG{HUP} = sub { remove_work(); POSIX::_exit(129) } unless ($SIG{HUP} // "") eq "IGNORE";
$SIG{PIPE} = sub { remove_work(); POSIX::_exit(141) } unless ($SIG{PIPE} // "") eq "IGNORE";

(my $digits = $DEADLINE) =~ s/^0+(?=[0-9])//;
my $BUDGET_MS = !length $digits ? 60000 : length $digits > 9 ? 600000 : $digits;
$BUDGET_MS = 600000 if $BUDGET_MS > 600000;
$BUDGET_MS = 1000 if $BUDGET_MS < 1000;

sub now { Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) }
my $END = now() + $BUDGET_MS / 1000;
sub remaining_ms { my $left = int(($END - now()) * 1000); $left < 0 ? 0 : $left }

sub listed {
  open(my $list, "<", $PROFILES) or return (0, 0);
  my $count = 0;
  while (my $line = <$list>) { $count++ if $line =~ $LISTED }
  return (close($list) ? 1 : 0, $count);
}

sub none_listed { my ($readable, $count) = listed(); return $readable && $count == 0 }

sub open_lock {
  my $handle;
  return $handle if sysopen($handle, $LOCK_PATH, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | $O_CLOEXEC, 0600);
  return undef unless $!{EEXIST};
  return $handle if sysopen($handle, $LOCK_PATH, O_RDWR | O_NOFOLLOW | $O_CLOEXEC);
  return undef;
}

sub take_lock {
  return 1 if $LOCK;
  my $tried = 0;
  while (!$tried || now() < $END) {
    $tried = 1;
    my $handle = open_lock();
    if ($handle && flock($handle, LOCK_EX | LOCK_NB)) {
      my @named = lstat($LOCK_PATH);
      my @held = stat($handle);
      if (@named && $named[0] == $held[0] && $named[1] == $held[1]) {
        $LOCK = $handle;
        return 1;
      }
      flock($handle, LOCK_UN);
    }
    close $handle if $handle;
    Time::HiRes::sleep(0.02);
  }
  return 0;
}

sub release_lock {
  return unless $LOCK;
  unlink $LOCK_PATH if none_listed();
  flock($LOCK, LOCK_UN);
  close $LOCK;
  undef $LOCK;
}

sub answer {
  my ($code, $decider) = @_;
  release_lock();
  print STDOUT "warden-unload-verdict: $code\n" if $ACTION eq "unload-initial";
  print STDERR "warden-unload-decider: $decider\n";
  exit $code;
}

sub decided {
  my ($code, $decider) = @_;
  unlink $ORIGIN if $code == 0;
  answer($code, $decider);
}

sub finish { release_lock(); exit $_[0] }

sub refuse_load {
  print STDERR "warden-load-refused: $_[0]\n";
  finish(73);
}

sub step0 {
  return 0 unless none_listed();
  unlink $ORIGIN;
  return 1;
}

sub own_proc {
  open(my $stat, "<", "/proc/self/stat") or return 0;
  my $line = <$stat>;
  close $stat;
  return defined $line && $line =~ /^([0-9]+) / && $1 == $$;
}

sub own_label_unconfined {
  open(my $current, "<", "/proc/self/attr/apparmor/current") or return 0;
  my $label = <$current>;
  close $current;
  return 0 unless defined $label;
  $label =~ s/[\0\n]+$//;
  return $label eq "unconfined";
}

sub parent_of {
  my ($pid) = @_;
  open(my $stat, "<", "/proc/$pid/stat") or return undef;
  my $line = <$stat>;
  close $stat;
  return undef unless defined $line;
  return (split / /, substr($line, rindex($line, ")") + 2))[1];
}

sub is_ancestor {
  my ($candidate) = @_;
  my $pid = $$;
  for (1 .. 4096) {
    $pid = parent_of($pid);
    return 0 unless defined $pid && $pid > 0;
    return 1 if $pid == $candidate;
  }
  return 0;
}

sub step1_held_by_another {
  my $handle;
  sysopen($handle, "$STORE/$ID.lock", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY) or return 0;
  my @status = stat($handle);
  return 0 unless @status && S_ISREG($status[2]) && $status[4] == $DAEMON_UID;
  my $query = pack("s s x4 q q i x4", F_WRLCK, 0, 0, 1, 0);
  fcntl($handle, F_GETLK, $query) or return 1;
  my ($type, undef, undef, undef, $holder) = unpack("s s x4 q q i x4", $query);
  return 0 if $type == F_UNLCK;
  return !(own_proc() && $holder > 0 && is_ancestor($holder));
}

sub own_namespace {
  open(my $namespace, "<", "/proc/self/ns/pid") or return;
  my @status = stat($namespace) or return;
  my $raw = pack("Q", 0);
  return ($status[1], unpack("Q", $raw)) if ioctl($namespace, $NS_GET_ID, $raw);
  return ($status[1], undef) if $!{ENOTTY};
  return;
}

sub initial_namespace {
  my ($inode, $id) = own_namespace() or return undef;
  return defined $id ? $id == $INITIAL_NAMESPACE_ID : $inode == $INITIAL_NAMESPACE_INODE;
}

sub origin_names_this_namespace {
  my $handle;
  sysopen($handle, $ORIGIN, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or return 0;
  my @status = stat($handle);
  return 0 unless @status && S_ISREG($status[2]) && $status[4] == 0 && ($status[2] & 07777) == 0600 && $status[3] == 1;
  my ($inode, $id);
  while (my $line = <$handle>) {
    $inode = $1 if $line =~ /^pid:\[([0-9]+)\]$/;
    $id = $1 if $line =~ /^id:([0-9]+)$/;
  }
  my ($own_inode, $own_id) = own_namespace() or return 0;
  return $own_id == $id if defined $id && defined $own_id;
  return defined $inode && $inode == $own_inode;
}

sub start_canary {
  my $prctl = $PRCTL{(POSIX::uname())[4]} // return undef;
  pipe(my $ready_read, my $ready_write) or return undef;
  my $pid = fork() // return undef;
  if ($pid == 0) {
    close $LOCK if $LOCK;
    close $ready_read;
    open(STDIN, "<", "/dev/null");
    open(STDOUT, ">", "/dev/null");
    open(STDERR, ">", "/dev/null");
    $) = "$DAEMON_GID $DAEMON_GID";
    POSIX::setgid($DAEMON_GID);
    POSIX::setuid($DAEMON_UID);
    POSIX::_exit(1) unless $< == $DAEMON_UID && $> == $DAEMON_UID;
    syscall($prctl, $PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 or POSIX::_exit(1);
    syscall($prctl, $PR_SET_PDEATHSIG, 9, 0, 0, 0) == 0 or POSIX::_exit(1);
    POSIX::_exit(1) unless getppid() == $OWNER;
    syswrite($ready_write, "r");
    close $ready_write;
    sleep(int($BUDGET_MS / 1000) + 1);
    POSIX::_exit(0);
  }
  close $ready_write;
  my $wanted = "";
  vec($wanted, fileno($ready_read), 1) = 1;
  my $wait = remaining_ms() / 1000;
  $wait = 1 if $wait < 1;
  my $ready = select(my $readable = $wanted, undef, undef, $wait) > 0 && sysread($ready_read, my $byte, 1) == 1;
  close $ready_read;
  return $pid if $ready;
  end_canary($pid);
  return undef;
}

sub end_canary {
  my ($pid) = @_;
  kill "KILL", $pid;
  waitpid($pid, 0);
}

sub read_task_file {
  my ($file, $task, $errors) = @_;
  my $handle;
  unless (open($handle, "<", $file)) {
    $$errors++ unless $!{ESRCH} || ($!{ENOENT} && !-d $task);
    return undef;
  }
  local $/;
  my $content = <$handle>;
  $$errors++ unless defined $content || $!{ESRCH};
  close $handle;
  return $content;
}

sub scan {
  my ($canary) = @_;
  my ($tasks, $errors, $canary_seen, @found) = (0, 0, 0);
  opendir(my $proc, "/proc") or return;
  for my $pid (grep { /^[0-9]+$/ } readdir $proc) {
    my $threads;
    unless (opendir($threads, "/proc/$pid/task")) {
      $errors++ unless $!{ENOENT} || $!{ESRCH};
      next;
    }
    for my $tid (grep { /^[0-9]+$/ } readdir $threads) {
      $tasks++;
      my $task = "/proc/$pid/task/$tid";
      my $label = read_task_file("$task/attr/apparmor/current", $task, \$errors);
      next unless defined $label;
      $canary_seen = 1 if $pid == $canary && length $label;
      next unless $label =~ $CARRIER;
      my $stat = read_task_file("$task/stat", $task, \$errors);
      next unless defined $stat;
      my $state = substr($stat, rindex($stat, ")") + 2, 1);
      push @found, "$pid/$tid" unless $state eq "Z" || $state eq "X";
    }
    closedir $threads;
  }
  closedir $proc;
  print STDERR "warden-unload-scan: tasks=$tasks carriers=" . scalar(@found) . " errors=$errors @found\n";
  return if $errors;
  return (\@found, $canary_seen);
}

sub run_parser {
  my @arguments = @_;
  my $pid = fork() // return -1;
  if ($pid == 0) {
    open(STDIN, "<", "/dev/null");
    open(STDOUT, ">&", \*STDERR);
    exec { $PARSER } $PARSER, @arguments or POSIX::_exit(127);
  }
  waitpid($pid, 0);
  return $? & 127 ? 128 + ($? & 127) : $? >> 8;
}

sub remove_profiles {
  my $file = "$WORK/policy";
  open(my $list, "<", $PROFILES) or return 0;
  my %names = map { $_ =~ $LISTED ? ($1 => 1) : () } <$list>;
  close $list or return 0;
  open(my $stubs, ">", $file) or return 0;
  printf {$stubs} "profile %s {\n}\n", $_ for sort keys %names;
  close $stubs or return 0;
  run_parser("-R", $file) if %names;
  return none_listed();
}

sub decide_locally {
  return undef unless own_label_unconfined() && own_proc();
  my $canary = start_canary() // return undef;
  my ($found, $canary_seen) = scan($canary);
  end_canary($canary);
  return undef unless $found && $canary_seen;
  return 75 if @$found;
  return remove_profiles() ? 0 : undef;
}

sub hand_off {
  return undef unless length $SYSTEMD_RUN;
  my $remaining = remaining_ms();
  return undef if $remaining < $MINIMUM_HAND_OFF_MS;
  my $bound = int(($remaining - 1000) / 1000);
  pipe(my $out_read, my $out_write) or return undef;
  pipe(my $err_read, my $err_write) or return undef;
  my $pid = fork() // return undef;
  if ($pid == 0) {
    open(STDIN, "<", "/dev/null");
    open(STDOUT, ">&", $out_write);
    open(STDERR, ">&", $err_write);
    exec { "/usr/bin/env" } "env", "-i", $SYSTEMD_RUN, "--wait", "--pipe", "--quiet", "--collect",
      "-p", "RuntimeMaxSec=$bound", "-p", "KillSignal=SIGKILL", "-p", "TimeoutStopSec=1",
      "--", $HELPER, "unload-initial", $ID, $remaining or POSIX::_exit(127);
  }
  close $out_write;
  close $err_write;
  my $kill_at = now() + ($remaining - 500) / 1000;
  my %read = (out => "", err => "");
  my %open = (out => $out_read, err => $err_read);
  while (%open && now() < $kill_at) {
    my $wanted = "";
    vec($wanted, fileno($_), 1) = 1 for values %open;
    next unless select(my $ready = $wanted, undef, undef, $kill_at - now()) > 0;
    for my $stream (keys %open) {
      next unless vec($ready, fileno($open{$stream}), 1);
      if (sysread($open{$stream}, my $chunk, 4096)) {
        $read{$stream} .= $chunk;
      } else {
        close $open{$stream};
        delete $open{$stream};
      }
    }
  }
  my $complete = !%open;
  close $_ for values %open;
  my $reaped = 0;
  while ($complete && !$reaped && now() < $kill_at) {
    $reaped = waitpid($pid, POSIX::WNOHANG()) != 0;
    Time::HiRes::sleep(0.01) unless $reaped;
  }
  unless ($reaped) {
    kill "KILL", $pid;
    waitpid($pid, 0);
  }
  print STDERR "warden-unload-unit: $_\n" for split /\n/, $read{err};
  return undef unless $complete;
  my @lines = split /\n/, $read{out};
  return undef unless @lines && $lines[-1] =~ /^warden-unload-verdict: (0|75|77|78)$/;
  return $1 == 0 || $1 == 75 ? $1 + 0 : undef;
}

sub load {
  refuse_load("/proc does not belong to the pid namespace of the caller") unless own_proc();
  my ($inode, $id) = own_namespace() or refuse_load("the pid namespace of the caller cannot be read");
  take_lock() or finish(77);
  my $status = run_parser("-K", "-a", "$WORK/policy");
  refuse_load("a profile of this session is already loaded") if $status == 239;
  finish($status) if $status != 0;
  my $staged = "$WORK/origin";
  my $published = 0;
  if (sysopen(my $origin, $staged, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)) {
    print {$origin} "pid:[$inode]\n";
    print {$origin} "id:$id\n" if defined $id;
    $published = close($origin) && link($staged, $ORIGIN);
    unlink $staged;
  }
  finish(0) if $published;
  remove_profiles();
  refuse_load("the origin could not be published, and what this load loaded is removed");
}

sub unload {
  take_lock() or answer(77, "lock-timeout");
  answer(0, "step0") if step0();
  answer(75, "step1") if step1_held_by_another();
  if (initial_namespace()) {
    my $local = decide_locally();
    decided($local, "D1") if defined $local;
  }
  release_lock();
  my $unit = hand_off();
  answer(75, "D2") if defined $unit && $unit == 75;
  take_lock() or answer(77, "lock-timeout");
  answer(0, defined $unit ? "D2" : "step0") if step0();
  answer(75, "step1") if step1_held_by_another();
  if (origin_names_this_namespace()) {
    my $local = decide_locally();
    decided($local, "D3") if defined $local;
  }
  answer(77, "last");
}

sub unload_initial {
  $SIG{PIPE} = "IGNORE";
  take_lock() or answer(77, "lock-timeout");
  answer(0, "step0") if step0();
  my $initial = initial_namespace();
  answer(77, "D1") unless defined $initial;
  answer(78, "D1") unless $initial;
  my $local = decide_locally();
  answer(77, "D1") unless defined $local;
  decided($local, "D1");
}

load() if $ACTION eq "load";
unload() if $ACTION eq "unload";
unload_initial() if $ACTION eq "unload-initial";
exit 64;
' -- "$ACTION" "$SESSION_ID" "$DEADLINE_MS" "$WORK_DIRECTORY" "$POLICY_DIRECTORY" "$SESSIONS_DIRECTORY" "$PARSER" \
    "$LOADED_PROFILES" "$DAEMON_UID" "$DAEMON_GID" "$SYSTEMD_RUN" "$HELPER_PATH"
}

case "$ACTION" in
  # Prints the policy this helper would load, and loads nothing. The clauses that hold the sandbox
  # together are written here in shell, so this is how a test asserts on the artifact rather than on
  # this file's own text: grepping the text was defeated three ways at once - a redirect on the
  # clause's continuation line, a transition aimed at the wrong stack, and the literal parked in an
  # uncalled function while the live line said pix.
  #
  # Discloses nothing the caller did not supply: the body is theirs and the headers are derivable
  # from the session id, which they already passed.
  dump)
    write_policy
    cat "$POLICY_FILE"
    ;;
  load)
    write_policy
    # -K because the parser's write-cache hit test is mtime plus basename, and every session on
    # this machine writes its policy to a file named "policy" in this helper's own work directory.
    # A body with an older mtime was measured loading another session's entire policy into the
    # kernel. The cache is off while /etc/apparmor/parser.conf ships fully commented out, so this
    # closes the path by policy rather than by an administrator not having uncommented a line.
    decide
    ;;
  unload | unload-initial)
    decide
    ;;
  *) refuse "unknown action: $ACTION" ;;
esac
HELPER

sudo install -m 0755 -o root -g root "$STAGED_HELPER" "$HELPER_PATH"

STAGED_SUDOERS=$(mktemp)
echo "$DAEMON_USER ALL=(root) NOPASSWD: $HELPER_PATH" > "$STAGED_SUDOERS"
chmod 0440 "$STAGED_SUDOERS"
# Validated before it is anywhere sudo reads. A malformed file already dropped into /etc/sudoers.d
# breaks sudo for every user on the machine, and validating it there is validating it too late.
sudo visudo -c -f "$STAGED_SUDOERS" > /dev/null
sudo install -m 0440 -o root -g root "$STAGED_SUDOERS" "$SUDOERS_FILE"

# Without this an upgraded machine keeps a grant for "apparmor_parser -r *", which is every narrowing
# above undone. Safe to run when none of it is present, and safe to run twice.
sudo rm -f /etc/sudoers.d/warden-apparmor-bwrap-override
sudo rm -f /etc/warden/apparmor-bwrap-override.sh
sudo rmdir /etc/warden 2> /dev/null || true
sudo rmdir /var/lib/warden/apparmor 2> /dev/null || true

LEGACY_OVERRIDE_FILE="/etc/apparmor.d/local/bwrap-userns-restrict"
LEGACY_LINE_MARKER=" -> bwrap//&unpriv_bwrap//&warden-sandbox-"
if sudo test -f "$LEGACY_OVERRIDE_FILE" && sudo grep -qF "$LEGACY_LINE_MARKER" "$LEGACY_OVERRIDE_FILE"; then
  # Only warden's own lines go, and only then is the vendor profile reloaded - the file belongs to
  # the distribution and may hold an administrator's own rules.
  sudo sh -c "grep -vF '$LEGACY_LINE_MARKER' '$LEGACY_OVERRIDE_FILE' > '$LEGACY_OVERRIDE_FILE.warden-new' || true"
  sudo chmod --reference="$LEGACY_OVERRIDE_FILE" "$LEGACY_OVERRIDE_FILE.warden-new"
  sudo mv "$LEGACY_OVERRIDE_FILE.warden-new" "$LEGACY_OVERRIDE_FILE"
  sudo /usr/sbin/apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
  echo "Removed warden 1.3.0 stacking lines from $LEGACY_OVERRIDE_FILE and reloaded the vendor profile."
fi

echo "Created $SESSIONS_DIRECTORY and $POLICY_DIRECTORY, installed $HELPER_PATH, and granted $DAEMON_USER passwordless sudo for it."
