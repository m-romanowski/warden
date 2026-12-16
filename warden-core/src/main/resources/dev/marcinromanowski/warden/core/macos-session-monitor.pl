BEGIN {
  my ($version) = sprintf('%vd', $^V) =~ /\A(\d+\.\d+)/;
  @INC = ("/System/Library/Perl/$version/darwin-thread-multi-2level", "/System/Library/Perl/$version");
}
use POSIX ();
use Time::HiRes ();

opendir(my $inherited_listing, '/dev/fd') or die "Cannot list inherited descriptors: $!";
my @inherited = map { /\A([0-9]+)\z/ ? ($1) : () } readdir($inherited_listing);
my $listing_descriptor = fileno($inherited_listing);
closedir($inherited_listing);
for my $descriptor (@inherited) {
  next if $descriptor <= 2 || $descriptor == $listing_descriptor;
  POSIX::close($descriptor);
}

my $environment_count = shift(@ARGV);
my @environment_values = splice(@ARGV, 0, $environment_count);
my ($endpoint, $terminal_mode, $startup_millis, $environment_names, $presence) = splice(@ARGV, 0, 5);
die 'Invalid launcher startup deadline' unless $startup_millis =~ /\A[1-9][0-9]*\z/;
my $startup_alarm_handler = $SIG{ALRM};
$SIG{ALRM} = sub { die 'Launcher did not complete control handover before its deadline'; };
Time::HiRes::alarm($startup_millis / 1000);
my @environment_names = split(/,/, $environment_names, -1);
die 'Invalid launcher environment frame' unless @environment_names == $environment_count && length($presence) == $environment_count;
for my $index (0..$environment_count-1) {
  my $key = $environment_names[$index];
  my $value = $environment_values[$index];
  die 'Invalid launcher environment value' unless substr($value, 0, 1) eq 'x';
  if (substr($presence, $index, 1) eq '1') { $ENV{$key} = substr($value, 1); }
  else { delete $ENV{$key}; }
}
my $launcher_group = getpgrp();
sub process_info {
  my ($pid) = @_;
  my $info = "\0" x 136;
  return () unless syscall(336, 2, $pid, 3, 0, $info, length($info)) == 136;
  return unpack('I30Q2', $info);
}
sub leader_birth {
  my @leader = process_info($launcher_group);
  return undef unless @leader && $leader[3] == $launcher_group && $leader[25] == $launcher_group;
  return join(':', @leader[30, 31]);
}
# No leader at start leaves the state UNKNOWN, which never latches and counts as running.
my $leader_birth = $terminal_mode eq 'INHERIT' ? leader_birth() : undef;
my $shell_group = -1;
if ($terminal_mode eq 'INHERIT') {
  my $ancestor = getppid();
  for (1..16) {
    last if $ancestor <= 1;
    my @process = process_info($ancestor);
    last unless @process && $process[3] == $ancestor;
    if ($process[25] != $launcher_group) { $shell_group = $process[25]; last; }
    $ancestor = $process[4];
  }
}
my $embedded = $terminal_mode eq 'EMBEDDED';
my ($tty, $original_modes, $foreground, $device_name, $device_handle, $device_identity);
my $terminal_error = '';
eval {
die 'Invalid terminal mode' unless $terminal_mode =~ /\A(NONE|INHERIT|EMBEDDED)\z/;
die 'EMBEDDED requires a PTY session leader' if $embedded && syscall(310, 0) != $$;
if ($terminal_mode ne 'NONE') {
  open($tty, '+<', '/dev/tty') or die "Terminal mode $terminal_mode requires a controlling terminal: $!";
  for my $fd (0..2) { die "Terminal mode $terminal_mode requires terminal descriptor $fd" unless POSIX::isatty($fd); }
  $foreground = POSIX::tcgetpgrp(fileno($tty));
  die "Cannot read terminal foreground: $!" unless defined($foreground) && $foreground >= 0;
  $original_modes = POSIX::Termios->new();
  $original_modes->getattr(fileno($tty)) or die "Cannot save terminal modes: $!";
}
};
$terminal_error = $@;
my $owns_terminal = defined($foreground) && $foreground == $launcher_group;
if ($embedded && $owns_terminal) {
  my @names;
  for my $fd (0..2) {
    my $name = POSIX::ttyname($fd);
    push(@names, $name) if defined($name) && $name =~ m{\A/dev/ttys[a-z0-9]+\z};
  }
  if (!@names) {
    opendir(my $devices, '/dev') or die "Cannot locate PTY device: $!";
    @names = map { "/dev/$_" } grep { /\Attys[a-z0-9]+\z/ } readdir($devices);
    closedir($devices);
  }
  for my $name (@names) {
    next unless sysopen(my $candidate, $name, 2 | 4 | 0x20000);
    my $group = POSIX::tcgetpgrp(fileno($candidate));
    next unless defined($group) && $group == $foreground;
    my @identity = stat($candidate);
    $device_name = $name;
    $device_handle = $candidate;
    $device_identity = join(':', @identity[0, 1, 6]);
    last;
  }
  die 'Cannot identify controlling PTY device before payload start' unless defined($device_name);
}
sub terminal {
  my ($group, $modes) = @_;
  return unless $owns_terminal;
  my $mask = POSIX::SigSet->new();
  POSIX::sigprocmask(POSIX::SIG_BLOCK(), POSIX::SigSet->new(POSIX::SIGTTOU()), $mask) or die "Cannot block SIGTTOU: $!";
  my $error;
  eval {
    POSIX::tcsetpgrp(fileno($tty), $group) or die "Cannot restore terminal foreground: $!" unless $embedded || !$group;
    if ($embedded) {
      my $restore;
      if (!sysopen($restore, $device_name, 2 | 4 | 0x20000)) {
        die "Cannot reopen original PTY: $!" unless $! == 2 || $! == 5 || $! == 6;
      } else {
        my @identity = stat($restore);
        if (join(':', @identity[0, 1, 6]) eq $device_identity) {
          my $restored = $modes->setattr(fileno($restore), POSIX::TCSANOW());
          die "Cannot restore original PTY modes: $!" unless $restored || $! == 5;
        }
        close($restore);
      }
    } else {
      $modes->setattr(fileno($tty), POSIX::TCSANOW()) or die "Cannot restore terminal modes: $!";
    }
  };
  $error = $@;
  POSIX::sigprocmask(POSIX::SIG_SETMASK(), $mask) or die "Cannot restore terminal signal mask: $!";
  die $error if $error;
}
sub execute {
  if (@ARGV > 2 && $ARGV[1] eq '-D' && $ARGV[2] eq 'WARDEN_TTY_0=/dev/null') {
    my @terminal_names = map { POSIX::ttyname($_) // '/dev/null' } (0..2);
    die 'Invalid terminal descriptor name' if grep { !m{\A/dev/[a-zA-Z0-9]+\z} } @terminal_names;
    opendir(my $devices, '/dev') or die "Cannot list terminal devices: $!";
    my @existing = map { "/dev/$_" } grep { /\Attys[0-9]+\z/ } readdir($devices);
    closedir($devices);
    if ($terminal_mode ne 'NONE') {
      my %attached = map { $_ => 1 } @terminal_names;
      @existing = grep { !$attached{$_} } @existing;
    }
    my $existing_regex = @existing ? '^(' . join('|', @existing) . ')$' : '^$';
    for (my $index = 1; $index < @ARGV && $ARGV[$index] ne '-f' && $ARGV[$index] ne '-p'; $index += 2) {
      die 'Invalid sandbox terminal parameter prefix' unless $ARGV[$index] eq '-D' && $index + 1 < @ARGV;
      for my $descriptor (0..2) {
        $ARGV[$index + 1] = "WARDEN_TTY_$descriptor=$terminal_names[$descriptor]"
          if $ARGV[$index + 1] eq "WARDEN_TTY_$descriptor=/dev/null";
      }
      $ARGV[$index + 1] = "WARDEN_EXISTING_TTYS=$existing_regex" if $ARGV[$index + 1] eq 'WARDEN_EXISTING_TTYS=^$';
    }
  }
  exec {$ARGV[0]} @ARGV;
  die "Cannot exec $ARGV[0]: $!";
}
POSIX::mkfifo("$endpoint-in", 0600) or die "Cannot create launcher command FIFO: $!";
POSIX::mkfifo("$endpoint-out", 0600) or die "Cannot create launcher state FIFO: $!";
open(my $control_read, '<', "$endpoint-in") or die "Cannot open launcher command FIFO: $!";
open(my $control_write, '>', "$endpoint-out") or die "Cannot open launcher state FIFO: $!";
fcntl($control_read, 2, 1) or die "Cannot protect launcher command descriptor: $!";
fcntl($control_write, 2, 1) or die "Cannot protect launcher state descriptor: $!";
send_line('CONNECTED');
my $handover = '';
while ($handover !~ /\n\z/) {
  my $count = sysread($control_read, my $part, 16);
  die 'Launcher closed before control handover' unless defined($count) && $count > 0;
  $handover .= $part;
  die 'Invalid launcher control handover' if length($handover) > 16;
}
die 'Invalid launcher control handover' unless $handover eq "OPEN\n";
Time::HiRes::alarm(0);
$SIG{ALRM} = $startup_alarm_handler;
sub send_line {
  my ($line) = @_;
  my $data = "$line\n";
  while (length($data)) {
    my $written = syswrite($control_write, $data);
    die "Cannot report session state: $!" unless defined($written) && $written > 0;
    substr($data, 0, $written, '');
  }
}
sub error_line {
  my ($error) = @_;
  send_line('ERROR ' . unpack('H*', substr($error, 0, 1024)));
}
sub notice_line {
  my ($notice) = @_;
  send_line('NOTICE ' . unpack('H*', substr($notice, 0, 1024)));
}
if ($terminal_error) { error_line($terminal_error); exit 127; }
pipe(my $group_read, my $group_write) or die "Cannot establish group handshake: $!";
pipe(my $gate_read, my $gate_write) or die "Cannot establish exec gate: $!";
pipe(my $exec_read, my $exec_write) or die "Cannot establish exec handshake: $!";
fcntl($exec_write, 2, 1) or die "Cannot protect exec descriptor: $!";
my $root;
my $fork = fork();
die "Cannot fork payload monitor: $!" unless defined($fork);
if (($embedded && $fork) || (!$embedded && !$fork)) {
  close($exec_read);
  close($control_read);
  close($control_write);
  close($group_read);
  close($gate_write);
  eval {
    if ($terminal_mode eq 'NONE') { POSIX::setsid() >= 0 or die "Cannot detach headless payload session: $!"; }
    elsif (!$embedded) { setpgrp(0,0) or die "Cannot establish payload process group: $!"; }
    syswrite($group_write, 'G') == 1 or die "Cannot report payload group: $!";
    close($group_write);
    sysread($gate_read, my $go, 1) == 1 or die 'Launcher closed before exec';
    close($gate_read);
    close($tty) if $tty;
    close($device_handle) if $device_handle;
    execute();
  };
  my $error = $@;
  syswrite($exec_write, substr($error, 0, 2048));
  POSIX::_exit(127);
}
$root = $embedded ? $launcher_group : $fork;
my $group = $embedded ? $launcher_group : $root;
my $anchor = 0;
if ($embedded) {
  $SIG{HUP} = 'IGNORE';
  $anchor = fork();
  die "Cannot fork process-group anchor: $!" unless defined($anchor);
  if (!$anchor) {
    close($control_read);
    close($control_write);
    close($exec_read);
    close($exec_write);
    close($group_read);
    close($group_write);
    close($gate_read);
    close($gate_write);
    close($tty) if $tty;
    close($device_handle) if $device_handle;
    open(STDIN, '<', '/dev/null') or POSIX::_exit(127);
    open(STDOUT, '>', '/dev/null') or POSIX::_exit(127);
    open(STDERR, '>', '/dev/null') or POSIX::_exit(127);
    $SIG{INT} = 'IGNORE';
    $SIG{QUIT} = 'IGNORE';
    $SIG{TERM} = 'IGNORE';
    $SIG{TSTP} = 'IGNORE';
    while (1) { select(undef, undef, undef, 60); }
  }
  setpgrp(0,0) or die "Cannot isolate PTY monitor group: $!";
}
my $sentinel = 0;
my $cont_read;
my $passed = 0;
my $payload_modes;
my ($resumer, $resume_read);
my ($resume_sender, $external_continue) = (0, 0);
my $continue_buffer = '';
my $handoff_observed = 0;
my $stop_refused = 0;
my $hangup = 0;
my $ended = 0;
my $stopped = 0;
my $reaped = 0;
my $reported = 0;
my $terminal_released = 0;
my $launcher_left = 0;
my $buffer = '';
my ($embedded_birth, $embedded_modes);
sub embedded_state {
  return 'UNAVAILABLE' unless $embedded;
  return 'EXITED' if getppid() != $root;
  my $info = "\0" x 136;
  my $length = syscall(336, 2, $root, 3, 0, $info, length($info));
  return 'UNAVAILABLE' unless $length == 136;
  my @identity = unpack('I30Q2', $info);
  return 'UNAVAILABLE' unless $identity[3] == $root && $identity[25] == $group;
  my $birth = join(':', @identity[30,31]);
  $embedded_birth = $birth unless defined($embedded_birth);
  return 'UNAVAILABLE' unless $birth eq $embedded_birth;
  return 'EXITED' if $identity[1] == 5;
  return 'UNAVAILABLE' unless $identity[28] == $group;
  if ($identity[1] == 4) {
    if (!$embedded_modes) {
      $embedded_modes = POSIX::Termios->new();
      $embedded_modes->getattr(fileno($tty)) or die "Cannot save stopped embedded modes: $!";
    }
    return 'STOPPED';
  }
  return 'RUNNING' if $identity[1] >= 1 && $identity[1] <= 3;
  return 'UNAVAILABLE';
}
sub resume_embedded {
  my $state = embedded_state();
  die 'Embedded terminal state is unavailable' if $state eq 'UNAVAILABLE';
  return 0 if $state eq 'EXITED';
  terminal($group, $embedded_modes) if $embedded_modes;
  my $sent = group_signal('CONT');
  $embedded_modes = undef;
  return $sent;
}
sub root_state {
  $stopped = 0;
  return if $reaped;
  my $waited = $embedded ? $anchor : $root;
  my $info = "\0" x 128;
  my $result = syscall(173, 1, $waited, $info, 4 | 8 | 1 | 32);
  die "Cannot observe payload exit: $!" if $result < 0;
  my @state = unpack('i6', $info);
  if ($state[3] && $state[2] == 5) {
    $stopped = 1;
  }
  if ($state[3] && $state[2] >= 1 && $state[2] <= 3) {
    $ended = 1;
    if (!$reported && !$embedded) {
      restore_terminal();
      send_line('EXIT ' . ($state[2] == 1 ? $state[5] : 128 + $state[5]));
      $reported = 1;
    }
  }
}
sub group_signal {
  my ($signal) = @_;
  return 0 if $reaped || ($embedded && $ended);
  my $sent = kill($signal, -$group);
  return 1 if $sent;
  return 0 if $! == 3;
  if ($! == 1) {
    for (1..50) {
      root_state();
      return 0 if $ended;
      select(undef, undef, undef, .001);
      return 1 if kill($signal, -$group);
      return 0 if $! == 3;
      last unless $! == 1;
    }
  }
  die "Cannot signal session process group: $!";
}
sub leader_state {
  return 'UNKNOWN' unless defined($leader_birth);
  my @leader = process_info($launcher_group);
  return 'GONE' unless @leader && $leader[3] == $launcher_group && $leader[25] == $launcher_group
    && join(':', @leader[30, 31]) eq $leader_birth;
  return 'STOPPED' if $leader[1] == 4;
  return 'RUNNING' if $leader[1] >= 1 && $leader[1] <= 3;
  return 'GONE';
}
# The shell takes the terminal back once the launcher's job stopped or ended, and keeps it until its fg.
sub observe_launcher {
  my ($current) = @_;
  my $leader = leader_state();
  if ($leader eq 'STOPPED' || $leader eq 'GONE') { $launcher_left = 1; }
  elsif ($leader eq 'RUNNING' && defined($current) && $current == $launcher_group) { $launcher_left = 0; }
  return $leader;
}
sub restore_terminal {
  return if $terminal_released;
    if ($embedded && $owns_terminal) { terminal($launcher_group, $original_modes); }
    elsif ($owns_terminal) {
      my $current = POSIX::tcgetpgrp(fileno($tty));
      my $leader = observe_launcher($current);
      my $held = defined($current) && $current > 0 && ($current == $group || $current == $launcher_group || (!$passed && !$launcher_left));
      my $reclaim = ($leader eq 'RUNNING' || $leader eq 'UNKNOWN') && $current != $shell_group;
      terminal($reclaim ? $launcher_group : 0, $original_modes) if $held;
    }
  $terminal_released = 1;
}
my $terminal_noticed = 0;
sub terminal_end_state {
  return $ended ? 'after the payload ended' : $passed ? 'while the payload was stopped and handed to the shell'
    : $stopped ? 'while the payload was stopped' : 'while the payload ran';
}
sub revoked {
  my ($reason) = @_;
  notice_line('Terminal revoked ' . terminal_end_state()
    . ", before the launcher closed the session, so the session ended as on a hangup: $reason");
  $terminal_noticed = 1;
  $hangup = 1;
}
sub cleanup {
  my @failures;
  eval { restore_terminal(); };
  push(@failures, $@) if $@;
  eval { group_signal('KILL'); };
  push(@failures, $@) if $@;
  # An unreaped root may have left the original group. Kill it before waiting.
  kill('KILL', $root) if !$embedded && !$reaped && !$ended;
  if ($resumer) { kill('KILL', $resumer); waitpid($resumer, 0); $resumer = 0; }
  if ($sentinel) { kill('KILL', $sentinel); waitpid($sentinel, 0); $sentinel = 0; }
  unless ($reaped) {
    my $waited = $embedded ? $anchor : $root;
    waitpid($waited, 0);
    $reaped = 1;
  }
  die join('', @failures) if @failures;
}

eval {
close($exec_write);
close($group_write);
close($gate_read);
sysread($group_read, my $established, 1) == 1 or die 'Payload group could not be established';
close($group_read);
send_line("BORN $root");
my $enrolled = '';
while ($enrolled !~ /\n\z/) {
  my $count = sysread($control_read, my $part, 16);
  die 'Launcher closed before root enrollment' unless defined($count) && $count > 0;
  $enrolled .= $part;
  die 'Invalid root enrollment reply' if length($enrolled) > 16;
}
die 'Invalid root enrollment handover' unless $enrolled eq "ENROLLED\n";
terminal($group, $original_modes) unless $embedded;
syswrite($gate_write, 'G') == 1 or die "Cannot release payload exec: $!";
close($gate_write);
$SIG{INT} = 'IGNORE';
$SIG{QUIT} = 'IGNORE';
$SIG{TERM} = 'IGNORE';
$SIG{PIPE} = 'IGNORE';
$SIG{TSTP} = 'IGNORE' if $embedded;
my $exec_error = '';
while (1) {
  my $count = sysread($exec_read, my $part, 2048);
  next if !defined($count) && $! == 4;
  die "Cannot read exec handshake: $!" unless defined($count);
  last if !$count;
  $exec_error .= $part;
}
close($exec_read);
if (length($exec_error)) {
  error_line($exec_error);
  cleanup();
  exit 127;
}
  $SIG{HUP} = sub { $hangup = 1; };
  if ($terminal_mode eq 'INHERIT') {
    pipe($cont_read, my $cont_write) or die "Cannot establish stop sentinel pipe: $!";
    pipe(my $sentinel_ready, my $sentinel_report) or die "Cannot establish sentinel handshake: $!";
    fcntl($cont_read, 2, 1) or die "Cannot protect sentinel pipe: $!";
    $sentinel = fork();
    die "Cannot fork stop sentinel: $!" unless defined($sentinel);
    if (!$sentinel) {
      close($sentinel_ready);
      close($control_read); close($control_write); close($tty) if $tty;
      open(STDIN, '<', '/dev/null'); open(STDOUT, '>', '/dev/null'); open(STDERR, '>', '/dev/null');
      close($cont_read);
      my $continue_action = POSIX::SigAction->new(sub {
        my ($name, $info) = @_;
        my $sender = ref($info) eq 'HASH' && defined($info->{code}) && $info->{code} == 0 ? ($info->{pid} // 0) : 0;
        syswrite($cont_write, pack('aL', 'C', $sender));
      }, POSIX::SigSet->new(), POSIX::SA_SIGINFO() | POSIX::SA_RESTART());
      POSIX::sigaction(POSIX::SIGCONT(), $continue_action) or die "Cannot observe continuation sender: $!";
      $SIG{HUP} = sub { syswrite($cont_write, pack('aL', 'H', 0)); };
      syswrite($sentinel_report, 'R') == 1 or POSIX::_exit(127);
      close($sentinel_report);
      while (1) { select(undef, undef, undef, 3600); }
    }
    close($sentinel_report);
    sysread($sentinel_ready, my $ready_byte, 1) == 1 or die 'Sentinel did not establish signal handlers';
    close($sentinel_ready);
    close($cont_write);
    setpgrp(0,0) or die "Cannot isolate monitor group: $!";
  } elsif (!$embedded) {
    setpgrp(0,0) or die "Cannot isolate headless monitor group: $!";
  }
  send_line("READY $root " . ($embedded ? 'EMBEDDED' : 'MONITORED') . " $$ $anchor $sentinel");
  my $observed = '';
  while ($observed !~ /\n\z/) {
    my $count = sysread($control_read, my $part, 1);
    next if !defined($count) && $! == 4;
    die 'Launcher closed before helper identity handover' unless defined($count) && $count > 0;
    $observed .= $part;
    die 'Invalid helper identity handover' if length($observed) > 16;
  }
  if ($observed eq "CLOSE\n") { cleanup(); send_line('CLOSED'); exit 0; }
  die 'Invalid helper identity handover' unless $observed eq "OBSERVED\n";
  while (1) {
    root_state();
    if ($embedded && getppid() != $root) { cleanup(); send_line('CLOSED'); exit 0; }
    last if $hangup;
    if ($cont_read) {
      my $signals = '';
      vec($signals, fileno($cont_read), 1) = 1;
      if (select($signals, undef, undef, 0) > 0) {
        my $count = sysread($cont_read, my $bytes, 128);
        last unless defined($count) && $count > 0;
        $continue_buffer .= $bytes;
        while (length($continue_buffer) >= 5) {
          my ($kind, $sender) = unpack('aL', substr($continue_buffer, 0, 5, ''));
          if ($kind eq 'H') { $hangup = 1; last; }
          die 'Invalid continuation report' unless $kind eq 'C';
          # A fast fg may precede the resumer's first foreground sample. Its own CONT is not fg.
          $external_continue = 1 if $passed && $sender > 0 && $sender != $resume_sender;
        }
        last if $hangup;
      }
    }
    if ($passed && $resumer) {
      my $ack = '';
      vec($ack, fileno($resume_read), 1) = 1;
      if (select($ack, undef, undef, 0) > 0) {
        sysread($resume_read, my $kind, 1) == 1 or die 'Resumer ended without handoff report';
        die 'Invalid resumer handoff' unless $kind eq 'H' || $kind eq 'N';
        $handoff_observed = $kind eq 'H';
        close($resume_read);
        waitpid($resumer, 0);
        $resumer = 0;
      }
    }
    # EMBEDDED never reads the terminal here, because its root leads the PTY session and the root's end revokes it.
    my $current = $tty && !$embedded ? POSIX::tcgetpgrp(fileno($tty)) : undef;
    if ($tty && !$embedded && (!defined($current) || $current < 0)) { revoked($!); last; }
    observe_launcher($current) if $tty && !$embedded;
    if (!$embedded && !$ended && $stopped && !$passed && !$owns_terminal && defined($current) && $current == $launcher_group) {
      # A launch that began with & has now been brought to the foreground.
      $owns_terminal = 1;
      $launcher_left = 0;
      terminal($group, $original_modes);
      group_signal('CONT');
    } elsif (!$embedded && !$ended && $owns_terminal && $stopped && !$passed && !$stop_refused
             && defined($current) && ($current == $group || $current == $launcher_group)) {
      $payload_modes = POSIX::Termios->new();
      $payload_modes->getattr(fileno($tty)) or die "Cannot save suspended payload modes: $!";
      pipe($resume_read, my $resume_write) or die "Cannot establish resumer report: $!";
      pipe(my $resume_gate, my $release_resume) or die "Cannot establish resumer gate: $!";
      $resumer = fork();
      if (!defined($resumer)) {
        my $reason = "Stop pass-through refused because resumer fork failed: $!";
        close($resume_read); close($resume_write); close($resume_gate); close($release_resume);
        notice_line($reason);
        $stop_refused = 1;
        next;
      }
      if (!$resumer) {
        close($control_read); close($control_write); close($cont_read);
        close($resume_read); close($release_resume);
        setpgrp(0,0) or POSIX::_exit(127);
        sysread($resume_gate, my $go, 1) == 1 or POSIX::_exit(127);
        close($resume_gate);
        my $kind = 'N';
        my $resume_deadline = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + .5;
        while (Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) < $resume_deadline) {
          my $owner = POSIX::tcgetpgrp(fileno($tty));
          if (!defined($owner) || $owner < 0 || $owner != $launcher_group) { $kind = 'H'; last; }
          select(undef, undef, undef, .005);
        }
        syswrite($resume_write, $kind) == 1 or POSIX::_exit(127);
        close($resume_write);
        kill('CONT', -$launcher_group);
        POSIX::_exit(0);
      }
      close($resume_write); close($resume_gate);
      $resume_sender = $resumer;
      $external_continue = 0;
      setpgrp($resumer, $resumer) or $! == 13 or die "Cannot isolate resumer: $!";
      terminal($launcher_group, $original_modes);
      kill('STOP', -$launcher_group) or die "Cannot suspend launcher group: $!";
      syswrite($release_resume, 'G') == 1 or die "Cannot release resumer: $!";
      close($release_resume);
      $passed = 1;
      $handoff_observed = 0;
    }
    if ($passed && ($handoff_observed || $external_continue) && !$ended && $current == $launcher_group) {
      terminal($group, $payload_modes);
      $launcher_left = 0;
      group_signal('CONT');
      $passed = 0;
    }
    my $readers = '';
    vec($readers, fileno($control_read), 1) = 1;
    my $ready = select($readers, undef, undef, .01);
    next if !defined($ready) && $! == 4;
    die "Cannot wait for launcher control: $!" unless defined($ready);
    next if !$ready;
    my $count = sysread($control_read, my $part, 1024);
    next if !defined($count) && $! == 4;
    die "Cannot read launcher control: $!" unless defined($count);
    last if !$count;
    $buffer .= $part;
    die 'Launcher control request exceeds limit' if length($buffer) > 4096;
    while ($buffer =~ s/\A([^\n]*)\n//) {
      my $line = $1;
      if ($line eq 'CLOSE') { cleanup(); send_line('CLOSED'); exit 0; }
      if ($line =~ /\ATSTATE (\d+)\z/) {
        my $sequence = $1;
        my $state = eval { embedded_state() };
        if ($@) { send_line('TERROR ' . $sequence . ' ' . unpack('H*', substr($@, 0, 1024))); }
        else { send_line('TSTATE ' . $sequence . ' ' . $state); }
        next;
      }
      if ($line =~ /\ATRESUME (\d+)\z/) {
        my $sequence = $1;
        my $result = eval { resume_embedded() };
        if ($@) { send_line('TERROR ' . $sequence . ' ' . unpack('H*', substr($@, 0, 1024))); }
        else { send_line('TRESUME ' . $sequence . ' ' . $result); }
        next;
      }
      die 'Unknown launcher control request' unless $line =~ /\A(KILL|TERM|0)\z/;
      my $signal = $1;
      root_state();
      my $result = eval { group_signal($signal) };
      if ($@) { error_line($@); }
      else { send_line('ACK ' . $result); }
    }
  }
  if ($hangup && !$terminal_noticed && $terminal_mode eq 'INHERIT') {
    notice_line('Terminal hung up ' . terminal_end_state() . ', before the launcher closed the session, so the session ended');
  }
  cleanup();
  send_line('CLOSED') if $hangup;
};
if ($@) {
  my $error = $@;
  eval { error_line($error); };
  eval { cleanup(); };
  eval { send_line('CLOSED'); };
  exit 127;
}
