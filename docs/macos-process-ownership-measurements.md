# macOS process ownership measurements

This historical round 7 prototype tested a fixed allow/deny pair. Its permissions predicate
produced a real false positive for an unrelated sandbox and was rejected. The replacement uses
a birth filter and 64 independently sampled permission bits. See
[session ownership and recovery](macos-session-ownership.md). The measurements below describe
the rejected pair, not the replacement implementation.

All measurements below used the assigned Tart guest, macOS 26.6.2 (25G83), arm64, uid 501.
The observer was an ordinary unsandboxed JVM without additional entitlements or root.
These are measurements of that OS build, not a public macOS API guarantee.

## Proposed predicate and counterexample

Each session profile received two random paths in its private session directory D: an
explicit `file-read-data` allowance for A and a denial for B. The observer queried each
process using the private `sandbox_check` SPI. The proposed ownership predicate was:

```
sandbox_check(pid, NULL, NONE) == 1
sandbox_check(pid, "file-read-data", PATH, A) == 0
sandbox_check(pid, "file-read-data", PATH, B) == 1
```

A process under a different sandbox was started before any of those session markers existed.
Its fixed policy was:

```scheme
(version 1)
(allow default)
(deny file-read-data (regex #"^.*/[^/]*[0-7]$"))
```

This policy refuses filenames ending in a character from 0 through 7. It does not know the
session directory or the random marker names. On the seventh generated pair it returned the
same permission tuple as the actual session:

| Process | PID | Native unique ID | PID version | Sandboxed | A | B | Stable identity |
|---|---:|---:|---:|---:|---:|---:|---|
| Public Warden payload | 14726 | 213463 | 570789 | 1 | 0 | 1 | yes |
| Unrelated sandboxed fixture | 14677 | 213414 | 570628 | 1 | 0 | 1 | yes |

The allowed marker ended in `ma-fd79d1f987cc48aeb87007fbaa0775dd`. The denied marker ended in
`mb-931628d23814413db650526d61115b01`. Both observations bracketed their queries with native
identity checks. Repeating identity and membership checks after STOP would still select the
unrelated process: its identity and policy remain unchanged.

The negative test deliberately asserts that this unrelated process is not owned and fails.
It sends no signals to that fixture. The harness closes its private stdin and collects exit 0
before closing the Warden session. No unrelated process was stopped or killed to establish
the counterexample.

Permission observations therefore cannot serve as exclusive session identity. A generic rule
in another profile can produce the same tuple. Strong protection against PID reuse does not
correct a mistaken attribution to a stable process.

## Positive controls and useful primitives

The initial controls passed: another Warden session, a byte-identical SBPL template with other
marker parameters, an ordinary user process, a genuinely code-signed App Sandbox fixture, the
observer JVM and its ordinary child. Those particular policies did not produce a colliding
tuple. Their success does not establish exclusivity against other possible policies.

The detached positive case stopped the observer JVM before releasing the payload's fork gate.
The intermediate process and root both exited and were fully reaped while the JVM could not
observe their ancestry. The leaf called `setsid`, was reparented to pid 1, and was still identified
by the markers. A private prototype passed six public-launch scenarios: close and subsequent
launcher sweep for NONE, INHERIT and EMBEDDED. Another JVM's launch preserved an active session;
a later launch reclaimed the detached leaf after the original JVM was killed. INHERIT retained
its descriptors and controlling terminal. EMBEDDED restored termios after the payload disabled
ECHO. These successful scenarios do not make the ownership predicate safe to deploy.

Cross-process `sandbox_check` worked without extra privileges. `proc_listallpids` plus an additional
`proc_listpids(PROC_UID_ONLY, uid)` query distinguishes candidates of the current uid from processes
whose detailed identity cannot be read. The latter query returned 306 readable identities out of
306 uid entries, with no identity errors. A full membership scan measured approximately 8.84 ms
for 350 uid processes and 20.42 ms for 1000. All fixture children were reaped.

`proc_signal_with_audittoken` accepted STOP, CONT and KILL using the native PID version. An
intentionally stale version returned ESRCH for all three and left the controlled child unchanged.
A correct token changed its state as expected. A simulated identity mismatch exercised CONT
with the original token and sent no KILL. No natural recheck mismatches were observed. This
measures a controlled stale-token case, not forced real PID reuse. Signal zero returns EINVAL
through this interface and cannot replace a `kill(pid, 0)` probe.

A later Tart row showed the stale version arising without any reuse. A failed start read its
monitor at PID version 101347 and native unique ID 44176. The monitor then exec'd perl and read
as version 101348 under the same unique ID, and every TERM and KILL sent to 101347 returned ESRCH
while the monitor kept running. The unique ID outlives an exec and the version does not. So the
exit read takes the PID and unique ID as the process and reads the version again for each signal.
When that read is refused, it signals the version of the last read that answered with the same PID
and unique ID. That token reaches no other process, because the kernel answers ESRCH for any other
version, but it misses an image loaded after that read, so the exit read reports that signal's
errno. A failed start whose monitor is still running after its cleanup reports that PID and
unique ID.

The prototype also exposed lifecycle requirements. Removing D or the marker files makes the
allowed-path query return denial. Markers must remain available throughout cleanup. Opening
and closing another descriptor for the manifest inode can release the process's POSIX locks,
even while Java's `FileLock` still appears valid. A successful lease prototype used one channel
for lock, reads and writes. Production work would also need to avoid a second open within the
same JVM and retain the lease through directory removal. A nested `sandbox_init` attempt in
the actual public profile returned EPERM and did not alter its marker results.

The private SPI entry points, ABI layouts and their future OS compatibility remain risks even
for a different ownership design. Relevant primary declarations are in Apple's
[XNU libproc implementation](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c),
[process information implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c)
and WebKit's [Sandbox SPI declarations](https://github.com/WebKit/WebKit/blob/main/Source/WTF/wtf/spi/darwin/SandboxSPI.h).

The source and raw XML for these exploratory probes remain in the local round 7 artifacts under
`.tmp/round7-marker-owner`, including the orchestrator result brief. They are separate from the
committed runtime and its release verification. The next ownership mechanism must establish
which processes belong to the session before it can authorize their termination.

The historical identity query used argument zero and omitted zombies. A missing root in that
query did not prove full reaping: the monitor deliberately retains a group-identity zombie in
NONE/INHERIT until cleanup. The replacement integration tests use argument one, which includes
zombies, and verify full reaping before native candidate cleanup.
