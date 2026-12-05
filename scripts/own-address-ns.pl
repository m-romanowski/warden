# The holder and the call init of the own-address row, which own-address-row.pl starts through sudo, flock and
# unshare. Runs as root and only as pid 1 of its own pid namespace, so its kill(-1) reaches only that namespace:
#   holder: in the row's network namespace and private mount namespace. Before it forks anything it mounts a private
#           tmpfs on /tmp, /var/crash and /var/lib/warden/sessions there, never on the host, and copies itself into a
#           root-only directory on that /tmp. The calls run from that copy. It writes nothing under a path the user
#           controls: run directory work is done by user steps. Its PATH is fixed, and its cwd is /. It holds the
#           store open, close-on-exec, from its mount until its unload step has finished, and unloads only while the
#           store path still names the directory that handle holds.
#   call:   one Gradle call's own pid namespace.
# Every process it starts is in its pid namespace and ends with it.
# Usage: perl own-address-ns.pl holder TREE RUN GRADLE_HOME RO_CACHE GRACE SETTLE   (records on stdin)
#        perl own-address-ns.pl call TREE SETTLE -- COMMAND...                      (records on stdin)
# Exit codes: holder 0, 1 or 3 (TwoRunVerdict's legs), call 0, 1 or 2 (a process left past the settle).
# See docs/real-kernel-validation.md
use strict;
use warnings;
use POSIX qw(WNOHANG);
use Fcntl qw(O_RDONLY O_DIRECTORY F_SETFD FD_CLOEXEC);

my $role = shift(@ARGV) // '';
die "own-address-ns.pl: not pid 1 of a pid namespace, refusing to run\n" unless $$ == 1;
END { $? = 1 unless $? == 0 || ($role eq 'holder' ? $? == 3 : $? == 2) }
$| = 1;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
my $STORE = '/var/lib/warden/sessions';
my $HELPER = '/usr/local/sbin/warden-apparmor-policy';
my $PROFILES = '/sys/kernel/security/apparmor/profiles';
my $PRIVATE = '/tmp/.own-address-row';
my $GATE = ':warden-core:ownAddressEnforcementGate';
my $RULE_LEG = '*OwnAddressRefusalEnforcementTest.refusesaTargetaRuleSendsToaLocalRouteInAnotherTable';

sub up { open(my $f, '<', '/proc/uptime') or return undef; my ($u) = split(' ', scalar(<$f>) // ''); return $u }
sub stamp {
  my $line = $_[0];
  $line =~ s/([\x00-\x1f\x7f])/sprintf('\\x%02x', ord($1))/ge;
  printf("[%s %s] %s\n", $role, up() // '?', $line);
}
sub exit_of { my ($s) = @_; return $s & 127 ? 128 + ($s & 127) : $s >> 8 }
sub bounded { my ($v, $name) = @_; die "own-address-ns.pl: $name must be a whole number of seconds from 1 to 300\n"
  unless defined $v && $v =~ /\A[1-9][0-9]{0,2}\z/ && $v <= 300; return $v }

{
  my @fds;
  if (opendir(my $d, '/proc/self/fd')) { @fds = grep { /\A[0-9]+\z/ && $_ > 2 } readdir($d); closedir($d) }
  POSIX::close($_) for @fds;
}

sub read_records {
  my $buf = '';
  while (index($buf, "\0\0") < 0) {
    my $n = sysread(STDIN, $buf, 65536, length($buf));
    die "own-address-ns.pl: input ended before its records did\n" unless $n;
  }
  return split(/\0/, substr($buf, 0, index($buf, "\0\0")));
}

sub user_of {
  my ($umask, $groups, @env) = @_;
  my ($uid, $gid, $name) = ($ENV{SUDO_UID} // '', $ENV{SUDO_GID} // '', $ENV{SUDO_USER} // '');
  die "own-address-ns.pl: SUDO_UID and SUDO_GID must name a user and group other than root\n"
    unless $uid =~ /\A[1-9][0-9]*\z/ && $gid =~ /\A[1-9][0-9]*\z/;
  (my $shown = $name) =~ s/([^\x21-\x7e])/sprintf('\\x%02x', ord($1))/ge;
  die "own-address-ns.pl: SUDO_USER '$shown' is not a name of letters, digits, '.', '_' or '-', which the row accepts\n"
    unless $name =~ /\A[A-Za-z0-9._-]+\z/;
  die "own-address-ns.pl: the umask record is not an octal mode\n" unless defined $umask && $umask =~ /\A0[0-7]{3}\z/;
  my %allowed = map { $_ => 1 } ($gid, split(' ', `id -G -- $name`));
  my @groups = split(' ', $groups // '');
  for my $g (@groups) {
    die "own-address-ns.pl: the groups record names '$g', which is not one of ${name}'s groups\n"
      unless $g =~ /\A[0-9]+\z/ && $allowed{$g};
  }
  my %env = map { /\A([^=]*)=(.*)\z/s ? ($1, $2) : () } @env;
  return { uid => $uid, gid => $gid, groups => \@groups, umask => $umask, env => \%env };
}

sub become_user {
  my ($u, $extra) = @_;
  my %want = map { $_ => 1 } ($u->{gid}, @{ $u->{groups} });
  POSIX::setgid($u->{gid}) or POSIX::_exit(125);
  $) = join(' ', $u->{gid}, sort { $a <=> $b } keys %want);
  POSIX::setuid($u->{uid}) or POSIX::_exit(125);
  my %have = map { $_ => 1 } split(' ', $));
  POSIX::_exit(125) if $< != $u->{uid} || $> != $u->{uid} || $( + 0 != $u->{gid}
    || join(',', sort keys %have) ne join(',', sort keys %want);
  umask(oct($u->{umask}));
  POSIX::sigprocmask(POSIX::SIG_SETMASK(), POSIX::SigSet->new());
  $SIG{$_} = 'DEFAULT' for qw(INT QUIT TERM);
  %ENV = (%{ $u->{env} }, %{ $extra // {} });
}

sub as_user {
  my ($u, $extra, @cmd) = @_;
  my $p = fork() // return 1;
  if ($p == 0) {
    open(STDIN, '<', '/dev/null');
    become_user($u, $extra);
    if (ref($cmd[0]) eq 'CODE') { $cmd[0]->(); POSIX::_exit(0) }
    { exec { $cmd[0] } @cmd };
    POSIX::_exit(127);
  }
  waitpid($p, 0);
  return exit_of($?);
}

sub wait_empty {
  my ($bound) = @_;
  my $start = up();
  while (1) {
    my $p = waitpid(-1, WNOHANG);
    next if $p > 0;
    return 1 if $p < 0;
    my $now = up();
    return 0 if !defined $start || !defined $now || $now >= $start + $bound;
    select(undef, undef, undef, 0.1);
  }
}

sub others {
  opendir(my $d, '/proc') or return ('/proc unreadable');
  my @left;
  for my $pid (grep { /\A[0-9]+\z/ && $_ != $$ } readdir($d)) {
    open(my $c, '<', "/proc/$pid/cmdline") or next;
    my $line = do { local $/; <$c> } // '';
    $line =~ tr/\0/ /;
    push(@left, "$pid " . substr($line, 0, 100));
  }
  return @left;
}

sub drain {
  my ($grace) = @_;
  my $termed = kill('TERM', -1);
  return 1 if wait_empty($grace);
  stamp("left $grace s after TERM: $_") for others();
  kill('KILL', -1);
  my $empty = wait_empty(10);
  stamp("drain termed=$termed empty=$empty");
  return $empty;
}

sub input_ended {
  my ($wait) = @_;
  my $rin = '';
  vec($rin, 0, 1) = 1;
  return select(my $rout = $rin, undef, undef, $wait // 0) > 0 && !sysread(STDIN, my $b, 4096);
}

if ($role eq 'call') {
  my ($tree, $settle) = splice(@ARGV, 0, 2);
  bounded($settle, 'SETTLE');
  shift(@ARGV) if @ARGV && $ARGV[0] eq '--';
  my $u = user_of(read_records());
  my $client = fork() // exit 1;
  if ($client == 0) {
    open(STDIN, '<', '/dev/null');
    become_user($u);
    chdir($tree) or POSIX::_exit(126);
    { exec { $ARGV[0] } @ARGV };
    POSIX::_exit(127);
  }
  my $status = 1;
  while ((my $p = waitpid(-1, 0)) > 0) { if ($p == $client) { $status = exit_of($?); last } }
  stamp("the Gradle call ended with $status");
  exit($status == 0 ? 0 : 1) if wait_empty($settle);
  stamp("left $settle s after the Gradle call: $_") for others();
  drain(10);
  exit(2);
}
die "own-address-ns.pl: unknown role '$role'\n" unless $role eq 'holder';

my ($tree, $run, $home, $rocache, $grace, $settle) = @ARGV;
our $SCRIPTS = $0 =~ m{\A(/.*)/[^/]*\z} ? $1 : die "own-address-ns.pl: the holder must be started by an absolute path\n";
bounded($grace, 'GRACE');
bounded($settle, 'SETTLE');
my @records = read_records();
my $u = user_of(@records);

sub mounted_tmpfs {
  my ($path) = @_;
  open(my $m, '<', '/proc/self/mountinfo') or return 0;
  my $found = '';
  while (<$m>) {
    my @f = split(' ');
    my ($sep) = grep { $f[$_] eq '-' } 0 .. $#f;
    $found = $f[$sep + 1] if defined $sep && $f[4] eq $path;
  }
  return $found eq 'tmpfs';
}

sub loaded_ids {
  open(my $p, '<', $PROFILES) or return undef;
  my %ids;
  while (<$p>) { $ids{$1} = 1 if /\Awarden-[a-z]+-([0-9a-f]{32})[\s\/]/ }
  return \%ids;
}

sub store_entries {
  opendir(my $d, $STORE) or return undef;
  return [sort grep { $_ ne '.' && $_ ne '..' } readdir($d)];
}

sub session_entry { my ($name) = @_; return $name =~ /\A[0-9a-f]{32}\z/ && -d "$STORE/$name" && !-l "$STORE/$name" }

sub must { system(@_) == 0 or do { stamp("before any work, '@_' failed, so the row does nothing"); exit 1 } }
my $loaded_at_start = loaded_ids() // do { stamp("$PROFILES cannot be read, so the row does nothing"); exit 1 };
must('mount', '-t', 'tmpfs', '-o', 'mode=1777,size=50%', 'tmpfs', '/tmp');
must('mount', '-t', 'tmpfs', '-o', 'mode=1777,size=64m', 'tmpfs', '/var/crash') if -d '/var/crash';
must('mount', '-t', 'tmpfs', '-o', "mode=0700,uid=$u->{uid},gid=$u->{gid},size=256m", 'tmpfs', $STORE);
mounted_tmpfs($STORE) && mounted_tmpfs('/tmp') or do { stamp('the private mounts are not in place'); exit 1 };
my $store_handle;
sysopen($store_handle, $STORE, O_RDONLY | O_DIRECTORY) && fcntl($store_handle, F_SETFD, FD_CLOEXEC)
  or do { stamp("cannot hold $STORE open, so the row does nothing"); exit 1 };
my $store_dev = (stat($store_handle))[0];
must('mkdir', '-m', '0700', $PRIVATE);
must('cp', '--', $0, "$PRIVATE/ns.pl");
chdir('/') or do { stamp('cannot change to /, so the row does nothing'); exit 1 };
must('ip', 'link', 'set', 'lo', 'up');
stamp("private /tmp, /var/crash and store mounted (store dev $store_dev), holder copied to $PRIVATE, uid $u->{uid}");
if (input_ended()) {
  stamp("the row's own process ended before the row started, so the row does nothing");
  exit 1;
}

my $netns = readlink('/proc/self/ns/net');
my %gradle = (GRADLE_USER_HOME => $home, GRADLE_RO_DEP_CACHE => $rocache);
my $results = "$tree/warden-core/build/test-results/ownAddressEnforcementGate";

sub step {
  my ($label, @cmd) = @_;
  my $extra = ref($cmd[0]) eq 'HASH' ? shift(@cmd) : undef;
  if (input_ended()) { stamp("the row's own process ended, so '$label' does not start"); POSIX::_exit(1) }
  my $s = as_user($u, $extra, @cmd);
  stamp("$label ended with $s");
  return $s;
}

sub call {
  my ($run_name, @extra) = @_;
  my @cmd = ('./gradlew', '--console=plain', '--no-daemon', '--offline', '-Pkotlin.compiler.execution.strategy=in-process',
    $GATE, '--rerun', @extra);
  return 1 if step("clearing the $run_name results", sub {
    opendir(my $d, $results) or POSIX::_exit(0);
    my $failed = 0;
    for my $xml (grep { /\ATEST-.*\.xml\z/ } readdir($d)) {
      next if unlink("$results/$xml");
      stamp("cannot remove $results/$xml: $!");
      $failed = 1;
    }
    POSIX::_exit($failed);
  });
  pipe(my $r, my $w) or return 1;
  my $p = fork() // return 1;
  if ($p == 0) {
    close($w);
    open(STDIN, '<&', $r) or POSIX::_exit(126);
    { exec { 'unshare' } 'unshare', '--pid', '--fork', '--kill-child', '--mount-proc', '--', 'perl', "$PRIVATE/ns.pl", 'call',
        $tree, $settle, '--', @cmd };
    POSIX::_exit(127);
  }
  close($r);
  my ($umask, $groups, @env) = @records;
  {
    local $SIG{PIPE} = 'IGNORE';
    print $w join("\0", $umask, $groups, (grep { !/\AGRADLE_(USER_HOME|RO_DEP_CACHE)=/ } @env),
      map { "$_=$gradle{$_}" } sort keys %gradle), "\0\0";
    close($w);
  }
  waitpid($p, 0);
  my $s = exit_of($?);
  stamp("the $run_name call ended with $s");
  step("copying the $run_name reports", sub {
    my @xml;
    if (opendir(my $d, $results)) { @xml = map { "$results/$_" } grep { /\ATEST-.*\.xml\z/ } readdir($d) }
    print("the $run_name run's Gradle call wrote no report\n") unless @xml;
    exec('cp', '--', @xml, "$run/$run_name/") if @xml;
  });
  return $s;
}

sub leaks_or_unreadable_after_the_first_call {
  my ($now, $entries) = (loaded_ids(), store_entries());
  my @found = (($now ? () : "$PROFILES cannot be read"), ($entries ? () : "$STORE cannot be read"),
    (map { "the row's store holds $_" } @{ $entries // [] }),
    (map { "profiles of session $_ are loaded, which were not when the row started" }
      sort grep { !$loaded_at_start->{$_} } keys %{ $now // {} }));
  stamp("after the first call, $_, so the row fails") for @found;
  return scalar(@found);
}

sub work {
  return 1 if step('the setup', { OWN_ADDRESS_ROW_NETNS => $netns }, "$SCRIPTS/own-address-setup.sh", $tree);
  my $first = call('first');
  my $first_found = leaks_or_unreadable_after_the_first_call();
  return 1 if step('the rule', "$tree/scripts/own-address-rule.sh");
  my $second = call('second', '--tests', $RULE_LEG);
  my $legs = step('TwoRunVerdict', '/bin/sh', '-c', 'java -cp "$1" dev.marcinromanowski.warden.kernelguard.TwoRunVerdict '
    . '"$2/first" "$2/second" "$3" > "$2/verdict.txt" 2>&1', '_', "$tree/build-logic/kernel-guard/build/libs/kernel-guard.jar",
    $run, $tree);
  return 1 if $first || $second || $first_found;
  return $legs == 0 || $legs == 3 ? $legs : 1;
}

my $worker = fork() // exit 1;
if ($worker == 0) {
  POSIX::_exit(work());
}
my $status = 1;
while (1) {
  my $done = 0;
  while ((my $p = waitpid(-1, WNOHANG)) > 0) { if ($p == $worker) { $status = exit_of($?); $done = 1 } }
  last if $done;
  if (input_ended(0.2)) {
    stamp("the row's own process ended, ending the row");
    $status = 1;
    last;
  }
}
my $empty = drain($grace);
stamp("namespace empty=$empty, others=" . scalar(others()));
my $now = loaded_ids() // do { stamp("$PROFILES cannot be read after the drain, so the row fails"); $status = 1; +{} };
my $entries = store_entries() // do { stamp("$STORE cannot be read after the drain, so the row fails"); $status = 1; [] };
my @left = grep { session_entry($_) } @$entries;
my %left = map { $_ => 1 } @left;
for my $name (@$entries) {
  stamp($left{$name}
    ? "warden left session $name in the row's store, its profiles " . ($now->{$name} ? 'loaded' : 'not loaded')
    : "warden left $name in the row's store");
}
for my $id (sort grep { !$loaded_at_start->{$_} && !$left{$_} } keys %$now) {
  stamp("profiles of session $id were loaded during the row and have no entry in its store, so they are not unloaded here");
}
$status = 1 if @$entries;
if (@left && $empty) {
  my @path = stat($STORE);
  my @held = stat($store_handle);
  if (@path && @held && $path[0] == $held[0] && $path[1] == $held[1] && mounted_tmpfs($STORE)) {
    for my $id (grep { !$loaded_at_start->{$_} } @left) {
      stamp("unloading the profiles of session $id, from this row's store: exit " . exit_of(system($HELPER, 'unload', $id)));
    }
  } else {
    stamp('the store is not the one this holder mounted, so nothing is unloaded');
  }
}
close($store_handle);
my $after = loaded_ids() // do { stamp("$PROFILES cannot be read after the cleanup, so the row fails"); $status = 1; +{} };
for my $id (sort grep { !$loaded_at_start->{$_} } keys %$after) {
  stamp("profiles of session $id, loaded during the row, are still loaded after its cleanup");
  $status = 1;
}
if (opendir(my $c, '/var/crash')) {
  my @reports = grep { !/\A\./ } readdir($c);
  stamp("crash reports written inside the row, named only: @reports") if @reports;
}
exit($status == 0 ? 0 : $status == 3 ? 3 : 1);
