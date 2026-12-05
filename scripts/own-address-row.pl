# The own-address row: runs ownAddressEnforcementGate twice on Linux, without and with the table-100 rule, then
# TwoRunVerdict, inside a pid, network and mount namespace of its own that own-address-ns.pl holds as root.
# This process has root create the per-user lock under /run/lock, then creates the run directory and the private
# Gradle home, holds the only write end of a pipe whose read end is the holder's stdin, sends its umask, groups and
# environment, and waits. It installs no signal handler. Every process below it ends with the holder's namespace.
# Usage: perl own-address-row.pl TREE [--offline] [--warm]
#   --offline  accepted for callers that pass it, the calls always run offline
#   --warm     first runs ./gradlew --no-daemon :warden-core:testClasses in TREE as the caller, online, for a
#              cold shared Gradle cache
# Environment:
#   OWN_ADDRESS_ROW_GRACE      seconds from TERM to KILL when the row ends its namespace, 1 to 300, default 30
#   OWN_ADDRESS_ROW_SETTLE     seconds a call's processes get to end after the call returns, 1 to 300, default 30
#   OWN_ADDRESS_ROW_LOCK_WAIT  seconds to wait for another row of this user to free the lock, 0 to 3600, default 60
#   GRADLE_RO_DEP_CACHE        the calls' read-only dependency cache, default <Gradle user home>/caches, refused
#                              together with --warm unless it resolves to that same caches directory
# Exit codes: 0 pass, 1 failure, 2 usage, 3 legs (TwoRunVerdict)
# Run directory: TREE/build/own-address-row/runs/<time>-<pid>/ with row.log, verdict.txt and each run's reports.
# See docs/real-kernel-validation.md
use strict;
use warnings;
use POSIX ();
use Cwd ();

END { $? = 1 unless $? == 0 || $? == 2 || $? == 3 }

sub exit_of { my ($s) = @_; return $s & 127 ? 128 + ($s & 127) : $s >> 8 }
sub fail { print("$_[0]\n"); exit 1 }
sub usage { print("usage: own-address-row.pl TREE [--offline] [--warm]\n"); exit 2 }
sub refuse { print("$_[0]\n"); exit 2 }
sub seconds {
  my ($name, $default, $least, $most) = @_;
  my $v = $ENV{$name} // $default;
  refuse("$name must be a whole number of seconds from $least to $most")
    unless $v =~ /\A(?:0|[1-9][0-9]{0,3})\z/ && $v >= $least && $v <= $most;
  return $v;
}

my $given = shift(@ARGV) // usage();
my $warm = 0;
for (@ARGV) { $_ eq '--offline' or $_ eq '--warm' && ($warm = 1) or usage() }
my $tree = Cwd::abs_path($given);
usage() unless defined $tree && -d $tree;
my ($grace, $settle, $lockwait) = (seconds('OWN_ADDRESS_ROW_GRACE', 30, 1, 300),
  seconds('OWN_ADDRESS_ROW_SETTLE', 30, 1, 300), seconds('OWN_ADDRESS_ROW_LOCK_WAIT', 60, 0, 3600));
my $shared = $ENV{GRADLE_USER_HOME} // "$ENV{HOME}/.gradle";
my $rocache = $ENV{GRADLE_RO_DEP_CACHE} // "$shared/caches";
if ($warm && defined $ENV{GRADLE_RO_DEP_CACHE}) {
  my ($ro, $filled) = (Cwd::abs_path($rocache), Cwd::abs_path("$shared/caches"));
  for ([$rocache, $ro], ["$shared/caches", $filled]) {
    refuse("--warm beside GRADLE_RO_DEP_CACHE compares $rocache with $shared/caches, and $_->[0] does not resolve yet."
      . " Create it, or run without --warm.") unless defined $_->[1];
  }
  refuse("--warm fills the dependency cache $shared/caches, which the calls do not read while GRADLE_RO_DEP_CACHE names"
    . " another one. They still read the wrapper, JDKs, gradle.properties and init scripts from $shared. The row"
    . " refuses the two together.")
    unless defined $ro && defined $filled && $ro eq $filled;
}
fail("the own-address row runs only on Linux") unless $^O eq 'linux';
my $scripts = Cwd::abs_path($0 =~ m{\A(.*)/[^/]*\z} ? $1 : '.') // fail("cannot resolve the row's own directory");
my $ns = "$scripts/own-address-ns.pl";
my $cache = ($ENV{XDG_CACHE_HOME} // "$ENV{HOME}/.cache") . "/warden-own-address-row";
my $home = "$cache/gradle-home";
my $lockdir = '/run/lock/warden-own-address-row';
my $lock = "$lockdir/$<.lock";
my $run = "$tree/build/own-address-row/runs/" . time() . "-$$";
my @hidden = map { my $h = $_; ($h, Cwd::abs_path($h) // $h) } ('/tmp', '/var/crash', '/var/lib/warden/sessions');
sub resolved {
  my ($path) = @_;
  my ($head, $tail) = ($path, '');
  until (-e $head || $head eq '' || $head eq '/') { $head =~ s{/([^/]*)\z}{} and $tail = "/$1$tail" }
  return (Cwd::abs_path($head eq '' ? '/' : $head) // $head) . $tail;
}
sub hidden_under {
  my ($path) = @_;
  my $real = resolved($path);
  for my $h (@hidden) { return $h if $real eq $h || index($real, "$h/") == 0 || $path eq $h || index($path, "$h/") == 0 }
  return;
}

for my $path ($tree, $run, $home, $shared, $rocache, $scripts) {
  my $h = hidden_under($path);
  fail("$path is under $h, which the row mounts over, so the row would not see it") if defined $h;
}

my $check = fork() // fail("fork: $!");
if ($check == 0) {
  POSIX::setsid();
  open(STDIN, '<', '/dev/null');
  open(STDOUT, '>', '/dev/null');
  open(STDERR, '>', '/dev/null');
  { exec { 'sudo' } 'sudo', '-n', '/bin/sh', '-c',
      'test -x /usr/bin/flock && /usr/bin/unshare --help | grep -q -- --kill-child && test -r "$1" '
      . '&& mkdir -p -m 0755 "$2" && test ! -L "$2" && test "$(stat -c %u:%a "$2")" = 0:755 '
      . '&& : >> "$2/$3.lock" && test ! -L "$2/$3.lock" && chmod 0600 "$2/$3.lock" '
      . '&& test "$(stat -c %u:%a "$2/$3.lock")" = 0:600', '_', $ns, $lockdir, $< };
  POSIX::_exit(127);
}
waitpid($check, 0);
fail("sudo -n without a terminal, /usr/bin/flock, unshare --kill-child, root's read of $ns, or a root-owned $lockdir"
  . " with a root 0600 lock is missing") if $?;
system('mkdir', '-p', "$run/first", "$run/second", $home) == 0 or fail("cannot create $run or $home");
my @hidden_records = sort grep { my $n = $_; grep { m{\A/} && defined hidden_under($_) } split(/:/, $ENV{$n} // '') } keys %ENV;
if ($warm) {
  my $warming = fork() // fail("fork: $!");
  if ($warming == 0) {
    open(STDIN, '<', '/dev/null');
    open(STDOUT, '>>', "$run/row.log") or POSIX::_exit(126);
    open(STDERR, '>&', \*STDOUT) or POSIX::_exit(126);
    chdir($tree) or POSIX::_exit(126);
    { exec { './gradlew' } './gradlew', '--no-daemon', ':warden-core:testClasses' };
    POSIX::_exit(127);
  }
  waitpid($warming, 0);
  my $warmed = exit_of($?);
  fail("the warm-up './gradlew --no-daemon :warden-core:testClasses' in $tree ended with $warmed, see $run/row.log")
    if $warmed != 0;
}
-d "$rocache/modules-2" or fail("$rocache/modules-2 is missing, so the offline calls have no dependency cache"
  . (defined $ENV{GRADLE_RO_DEP_CACHE} ? " (from GRADLE_RO_DEP_CACHE)" : ""));
-d "$shared/wrapper/dists" or fail("$shared/wrapper/dists is missing, so the offline calls have no Gradle distribution");
for my $entry (qw(wrapper jdks gradle.properties init.d init.gradle init.gradle.kts)) {
  next unless -e "$shared/$entry" && !-e "$home/$entry" && !-l "$home/$entry";
  symlink("$shared/$entry", "$home/$entry") or fail("cannot link $home/$entry: $!");
}

if (@hidden_records) {
  my $warning = "these environment records name paths under a directory the row mounts over, so the calls will not"
    . " see them: @hidden_records\n";
  print($warning);
  if (open(my $l, '>>', "$run/row.log")) { print $l $warning; close($l) }
}

my @records = (sprintf('%04o', umask()), do { my %seen; join(' ', grep { !$seen{$_}++ } split(' ', $))) },
  map { "$_=$ENV{$_}" } sort keys %ENV);
pipe(my $read, my $write) or fail("pipe: $!");
my $child = fork() // fail("fork: $!");
if ($child == 0) {
  open(STDIN, '<&', $read) or POSIX::_exit(126);
  open(STDOUT, '>>', "$run/row.log") or POSIX::_exit(126);
  open(STDERR, '>&', \*STDOUT) or POSIX::_exit(126);
  POSIX::setsid() or POSIX::_exit(126);
  { exec { 'sudo' } 'sudo', '-n', '--', '/usr/bin/flock', '-w', $lockwait, '-E', '75', $lock,
      '/usr/bin/unshare', '--pid', '--fork', '--kill-child', '--mount-proc', '--', '/usr/bin/unshare', '--net', '--',
      '/usr/bin/perl', $ns, 'holder', $tree, $run, $home, $rocache, $grace, $settle };
  POSIX::_exit(127);
}
close($read);
{
  local $SIG{PIPE} = 'IGNORE';
  syswrite($write, join("\0", @records) . "\0\0");
}
waitpid($child, 0);
my $code = exit_of($?);
close($write);
if (open(my $v, '<', "$run/verdict.txt")) { print while <$v> }
if ($code == 75) {
  print("another own-address row of this user still holds $lock after ${lockwait} s, so this one did not start\n");
  exit 1;
}
print("the row ended with $code, see $run/row.log\n") if $code != 0;
exit($code == 0 ? 0 : $code == 3 ? 3 : 1);
