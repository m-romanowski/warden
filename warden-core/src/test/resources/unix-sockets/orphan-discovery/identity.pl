use strict;
use warnings;
my $pid = 0 + $ARGV[0];
my $buffer = "\0" x 56;
$! = 0;
my $count = syscall(336, 2, $pid, 17, 0, $buffer, 56);
my $error = 0 + $!;
print join(' ', $count, $error, unpack('x16 Q Q l l', $buffer)), "\n";
exit($count == 56 ? 0 : 1);
