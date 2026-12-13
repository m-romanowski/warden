use POSIX ();
my ($endpoint, $mode) = @ARGV;
POSIX::mkfifo("$endpoint-in", 0600) or die $!;
POSIX::mkfifo("$endpoint-out", 0600) or die $!;
chmod($mode eq 'bad-mode' ? 0666 : 0600, "$endpoint-in", "$endpoint-out") == 2 or die $!;
open(my $commands, '<', "$endpoint-in") or die $!;
open(my $states, '>', "$endpoint-out") or die $!;
syswrite($states, "CONNECTED\n");
my $line = '';
while ($line !~ /\n\z/) { sysread($commands, my $byte, 1) == 1 or die 'EOF'; $line .= $byte; }
die 'handover' unless $line eq "OPEN\n";
pipe(my $helper_read, my $helper_write) or die $!;
my $child = fork();
die $! unless defined($child);
if (!$child) {
  close($commands); close($states); close($helper_read);
  setpgrp(0, 0) or die $!;
  my $helper = 0;
  if ($mode eq 'helpers') {
    $helper = fork(); die $! unless defined($helper);
    if (!$helper) { close($helper_write); exec('/bin/sleep', '30'); die $!; }
  }
  syswrite($helper_write, "$helper\n"); close($helper_write);
  exec('/bin/sleep', '30'); die $!;
}
close($helper_write);
my $helper = <$helper_read>; chomp($helper); close($helper_read);
my $kind = index($mode, 'embedded-') == 0 ? 'EMBEDDED' : 'MONITORED';
syswrite($states, "BORN $child\n");
$line = '';
while ($line !~ /\n\z/) { sysread($commands, my $byte, 1) == 1 or die 'EOF before enrollment'; $line .= $byte; }
die 'enrollment' unless $line eq "ENROLLED\n";
syswrite($states, "READY $child $kind $$ $helper\n");
$line = '';
while ($line !~ /\n\z/) { sysread($commands, my $byte, 1) == 1 or last; $line .= $byte; }
die 'identity' unless $line eq "OBSERVED\n";
if ($mode =~ /\Aembedded-terminal/) {
  my $running = 0;
  while (1) {
    my $request = <$commands>;
    last unless defined($request);
    last if $request eq "CLOSE\n";
    if ($request =~ /\ATSTATE (\d+)\n\z/) {
      my $sequence = $1;
      next if $mode eq 'embedded-terminal-timeout' && $sequence == 1;
      syswrite($states, "TSTATE 0 RUNNING\n") if $mode eq 'embedded-terminal-stale';
      my $state = $mode eq 'embedded-terminal-error' ? 'UNAVAILABLE' : $running ? 'RUNNING' : 'STOPPED';
      syswrite($states, "TSTATE $sequence $state\n");
    } elsif ($request =~ /\ATRESUME (\d+)\n\z/) {
      my $sequence = $1;
      if ($mode eq 'embedded-terminal-error') {
        syswrite($states, 'TERROR ' . $sequence . ' ' . unpack('H*', 'terminal observation unavailable') . "\n");
      } else { $running = 1; syswrite($states, "TRESUME $sequence 1\n"); }
    } elsif ($request eq "0\n") {
      syswrite($states, "TSTATE 1 RUNNING\n") if $mode eq 'embedded-terminal-timeout';
      syswrite($states, "ACK 1\n");
    } else { die 'unexpected terminal request'; }
  }
  kill('KILL', $child); waitpid($child, 0); syswrite($states, "CLOSED\n"); exit 0;
}
if ($mode eq 'embedded-release') {
  while (1) {
    my $request = <$commands>;
    last unless defined($request);
    waitpid($child, POSIX::WNOHANG());
    if ($request =~ /\ATSTATE (\d+)\n\z/) {
      syswrite($states, "TSTATE $1 RUNNING\n");
    } elsif ($request eq "TERM\n" || $request eq "KILL\n") {
      my $sent = kill(substr($request, 0, 4), $child);
      waitpid($child, POSIX::WNOHANG());
      syswrite($states, 'ACK ' . ($sent ? 1 : 0) . "\n");
    } elsif ($request eq "0\n") {
      syswrite($states, 'ACK ' . (kill(0, $child) ? 1 : 0) . "\n");
    } elsif ($request eq "CLOSE\n") {
      kill('KILL', $child); waitpid($child, 0); syswrite($states, "CLOSED\n"); exit 0;
    } else { die 'unexpected release request'; }
  }
  exit 0;
}
if ($mode eq 'notice') {
  syswrite($states, 'NOTICE ' . unpack('H*', 'fixture monitor notice') . "\n");
  my $request = <$commands>;
  die 'probe' unless defined($request) && $request eq "0\n";
  syswrite($states, "ACK 1\n");
  $request = <$commands>;
  kill('KILL', $helper) if $helper;
  kill('KILL', $child);
  waitpid($child, 0);
  die 'close' unless defined($request) && $request eq "CLOSE\n";
  syswrite($states, "CLOSED\n");
  exit 0;
}
$line = '';
while ($line !~ /\n\z/) { sysread($commands, my $byte, 1) == 1 or last; $line .= $byte; }
kill('KILL', $helper) if $helper;
kill('KILL', $child);
waitpid($child, 0);
exit 0 if $mode eq 'embedded-kill' && $line eq "KILL\n";
if ($mode =~ /(?:closed|no-ack|error)-signal\z/) {
  die 'signal' unless $line =~ /\A(?:KILL|TERM|0)\n\z/;
  if ($mode =~ /error-signal\z/) { syswrite($states, 'ERROR ' . unpack('H*', 'fixture monitor refusal') . "\n"); }
  unless ($mode =~ /no-ack-signal\z/) {
    syswrite($states, "EXIT 0\n") unless $kind eq 'EMBEDDED';
    syswrite($states, "CLOSED\n");
  }
  exit 0;
}
die 'close' unless $line eq "CLOSE\n";
if ($mode eq 'error') { syswrite($states, 'ERROR ' . unpack('H*', 'fixture monitor refusal') . "\n"); }
syswrite($states, "CLOSED\n") unless $mode eq 'no-ack';
