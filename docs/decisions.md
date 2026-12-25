# Decisions

What was chosen, what it cost, and what was rejected and why. A decision is here because a reader
changing this code would otherwise make it again.

## A caller's deny is never out-ranked by warden's own grant

Rejected: writing warden's own clauses as `priority=1 <session>/** mrwix`, so its control plane
survives a caller's broad deny. That lets a confined process copy `/bin/dash` into the session
directory and execute it while the caller's `deny /tmp/** wx,` is in force.

A generated profile is an addition to the caller's policy, not an override of part of it. So a caller
rule that would out-rank one of warden's own clauses refuses the launch instead, naming the path,
which the caller can act on. Clauses warden derives from a caller's deny, such as its locks, are that
deny's own cost. Of the clauses warden writes for itself, two beat a caller's rule. On Linux it is
the deny over the encrypted-home private region: an allow naming the region is refused, and one
reaching it only through a wildcard is carried and loses there without a word, see
[limits.md](limits.md). On macOS every profile denies, after the caller's rules, writes to an entry of
its reserved profile and probe names and changes to their parent, so a caller's write grant over that
place loses there, see [macos-seatbelt.md](macos-seatbelt.md#the-host-tools-and-the-profile).
`ALLOW_EXCEPTION` remains the one decision that out-ranks a deny, and the caller writes it
themselves.

> `refusesTheCallerDenyThatCoversWhatWardenItselfNeeds`,
> `refusesTheCallerExceptionOverWhatWardenNeedsBecauseItOutRanksWardensOwnClauses`,
> `profileTooLargeToGoAsTextStartsUnderWriteGrantOverItsPlaceWithTheProfileNameDeniedAfterTheGrant`

## The ancestor lock is charged by every deny and exception, whatever kinds it names

A deny naming only `EXECUTE` or `LOCK` still refuses renaming the directories its pattern pins. That
is wider than a reader expects, and it stays, because both ways of narrowing it were unsound:

- **asking whether any write grant in the caller's list reaches past the pattern's prefix.** That
  question cannot see what the distribution abstractions the Linux profile includes grant
- **asking whether the deny's own kinds leave the matched file renamable.** Another rule in the same
  list decides that. A filename-anchored read deny beside an `EXECUTE` deny refused every file-level
  route to the program, and one rename of its directory ran it

Whether a given lock buys anything is a question about the whole rule list, which one rule cannot
answer. So warden never leaves it out by itself. A caller can, for a deny that names `WRITE` alone, because
only the caller knows whether another rule relies on the same lock, see
[rule-model.md](rule-model.md#a-write-deny-whose-directories-may-move). The open cost this leaves is recorded
in [deny-spellings.md](deny-spellings.md).

An exception also pins every directory above its exact path. The filename-only deny `**/.env` pins
nothing, so without that another directory could take the place of the exception's parent or
grandparent and supply other denied bytes under the excepted name, measured in three of three runs on
each platform.

**A lock is raised above every exception if and only if its directory lies above an exception, under
any spelling. Every other lock keeps its strength, place and text.** What the host holds at a name
plays no part. A rule that spared regular files was tried and rejected, because it let the payload of
one session choose the strength in the next: after it deleted the file, the `WRITE` exception over it
stopped working. What the rule leaves open is in [limits.md](limits.md#the-directories-above-an-exception).

Rejected: no lock in a filesystem the Linux launch creates. A bind below a directory there moves with
that directory. The launch makes those directories instead, before the caller's binds, and nothing in
the caller's own content.

Rejected: choosing the start directory in place of bwrap. Three attempts each differed from bwrap's own
choice in another case. The launch leaves that choice to bwrap and does not make the directory instead,
at the cost stated in [limits.md](limits.md#the-directories-above-an-exception).

> `writeExceptionOverridesTheLockThatDeniesAlonePutOnItsNameWhateverTheHostHoldsThere`,
> `directoryAboveAnExceptionIsRaisedWhateverTheHostHoldsThere`,
> `ruleSetWithoutAnyExceptionKeepsItsStoredTextOnBothPlatforms`,
> `onlyTheAncestorLockAsksAnyPathForTheDirectoriesItPins`,
> `executeDenyHoldsWhereTheWriteGrantNamesDirectoriesOnly`,
> `refusesTheDenyEnforceableOnlyByFreezingEveryDirectoryWhateverKindItNames`

## The hard-link disclosure is accepted, not closed

A second hard link to a denied file reads it out on both platforms, because a path blacklist cannot
see a second name for one inode. The matrix states the disclosure rather than asserting a protection
warden does not have.

Rejected:

- **a scan that emits a deny per name found** closes it at no functional cost but walks every bound
  tree at every launch, 28 seconds on a workspace of 881,956 entries
- **`st_nlink` as a cheap trigger for that scan** answers about names while policy matches paths, is
  unsound against a process outside the sandbox, and fires on ordinary workspaces: after one
  `git clone --local` leaves 4,304 of 4,329 files under `.git` with a second name outside every
  bound tree
- **Landlock**, which matches the inode rather than the path and closes both the pre-existing link
  and one planted after launch. In an inode-exclusive configuration ordinary tools break: `git init`
  cannot write its own config, `cc` cannot link, `sed -i` cannot create its temp file. Any directory
  rule carrying `READ_FILE` reopens the hole
- **a `fanotify` inode mark**, which closes both routes at no functional cost, needs `CAP_SYS_ADMIN`
  and a second root daemon per session, and fails open when that daemon dies

## A second path to one directory is open

A `mount --bind` gives one directory two paths that each resolve to themselves, with `st_nlink` at 1.
A caller who declares a `PathMount` over the second name hands the payload a route to denied bytes,
for reads and for writes.

Rejected: a guard comparing `dev` plus `ino` along ancestor chains. It misses five shapes, including
a deny spelled with the second name while the mount carried the first, and one where its verdict
depended on the order mounts were declared in.

A mechanism that would answer it composes `(dev, fsroot)` from the mount table and canonicalises the
deny and the mount, not one of them. `/proc/self/mountinfo` has no source-path field, so the
composition needs the deepest enclosing entry, octal unescaping of the root field, overmount
resolution by mount id, and a refusal wherever no host path composes. macOS has no such table, and an
unprivileged caller can mount a `tmutil` snapshot to get a second path at a different device.

## warden guards what it runs, not what runs it

warden holds the integrity of what it executes and of what it hands root to execute. The process that
runs warden is a host tool like any other, and a write grant over its class path, its JDK, its build
tool or the user's shell is the caller's choice, see [limits.md](limits.md#what-the-host-runs-later).

Rejected: refusing a write grant that may reach warden's own jars, and carving those jars out of such
a grant with warden's own denies. Each guarded two jars of a JVM whose dependencies, JDK, build
caches, init scripts and settings, and the user's shell files, the same grants reach. So neither
closed the route it was built for, and the refusal also stopped cache and build work a payload does
legitimately. Both decided by comparing spellings while both kernels match objects, so a sandbox root
reached through a link, a case variant on macOS or a class path entry that is a link each skipped the
guard. Four design rounds each found a new gap of this kind.

## The denies compile in a profile of their own

A list of 214 denies over 120 patterns and about 80 rules around them took the parser 29.3 s as one
profile, on Ubuntu 26.04 with parser 5.0.2. The session's four profiles take 1.2 to 1.3 s with the same list.
The time comes from the denies meeting the broad grants in one automaton: half of the list
still took 78 to 83 % of it, and the grants narrowed to one tree brought it to 1.8 s. So the two are loaded
as two profiles the payload carries together, see
[linux-apparmor.md](linux-apparmor.md#the-callers-rules-stand-in-two-profiles).

warden's own six denies over the encrypted-home region stand with the grants, beside the include they narrow.
Among the denies of that list they took the compilation from 1.2 s to 2.4 to 2.6 s, and the grants compile in
0.03 s with them and without them.

The price is one more profile in every access check. Opening and closing a granted file took 2774 ns under
the four profiles and 2424 ns under three, 1029 ns without any. That is 0.35 microseconds for each open, so a
build that opens a million files pays about a third of a second. The kernel memory of a session went from
858 KiB to 193 KiB with that list and from 68 KiB to 46 KiB without one. Both were taken before the six moved.

Every session loads its own pair, whatever its list. Rejected: one denies profile shared by all sessions
with the same list. A second is not worth the questions of who loads it, who removes it last and what a
crash leaves, and an exception of one session would open its path for the others. Rejected too: the split
only above some size of the list, because it saves a short list a third of a microsecond for each open and leaves two texts,
two labels and two sets of rows.

## The privileged-command timeout is one fixed default a caller can override

The default is one constant, `SandboxTimeouts.DEFAULT_PRIVILEGED_COMMAND`, not a value computed from
the rule list. The slow privileged call is the AppArmor policy load, and nothing in a rule list
predicts what it costs: its compile time follows the pattern set rather than the number of clauses, and
it was non-monotonic where denies and grants stood in one profile, so a strict subset of a deny list
could compile slower than the whole list. A limit computed from the rules would claim a precision nobody
has, so one fixed default sits above the policy loads that were measured.

It is overridable because the cost belongs to the caller's own patterns and the machine they run on,
neither of which warden can see. A caller whose launch fails on this timeout while the policy loads
raises it with `SandboxTimeouts.withPrivilegedCommand`, above the load they measured for that rule
list on that kind of machine.

> `privilegedCommandDefaultClearsMeasuredPolicyLoad` holds that the default is above one minute,
> `requestBuiltWithoutTimeoutsGetsTheDefaults` that a request built without timeouts carries the
> defaults, and `overridingOneLeavesTheOthersAtTheirDefaults` that the override leaves the
> graceful-shutdown default as it was

## A brokered route matches the raw path, and spellings a reader maps are refused

Rejected: matching a route against the path Jetty canonicalises. Jetty passes `..`, `/./`, `;a=b`
and `%6d` on raw and resolves them in its canonical path, so a prefix route on the canonical form
would admit a raw path the upstream reads as another one. warden matches the bytes the client sent,
so any other spelling of a path can only fail to match, and refuses every spelling a reader could
turn into a separator or a dot segment: an ASCII escape of a reserved byte, malformed or overlong
UTF-8, a segment whose NFKC form holds a separator, `%` or a control, and a segment of dots and
spaces. NFKC is checked because an upstream that normalises Unicode reads `．．／` as `../`. A segment
holding a Default_Ignorable_Code_Point is refused too, because NFKC keeps U+00AD, U+200B and U+034F
and a reader that drops them, as NFKC_Casefold and UTS 46 do, reads `.%C2%AD.` as `..`. A segment of
dots and Unicode White_Space is refused, because NFKC keeps U+1680 and U+2028 and a reader that strips
white space reads `..`. Both rules read the Unicode property rather than a list, so a hand-kept list
cannot fall behind it, and they refuse ZWJ and ZWNJ in a path segment under any route. A reader that
maps a path beyond decoding, NFKC, ignorable characters and trimming, such as one that reads `+` as a
space, is outside the guarantee.

## Four response fields are stripped by default

`Set-Cookie`, `Set-Cookie2`, `Authentication-Info` and `Proxy-Authentication-Info` can carry a
session or a credential the hook's upstream issues, so warden strips them in every case.
`keepingResponseField` names one at a time for an upstream that needs it. warden writes no credential,
and everything else the hook returns reaches the payload, so a route whose answer carries a credential
or something derived from one, a signed URL in a redirect or a body or an error body that quotes the
key, must not be brokered. A hook forwards an allowlist of request fields rather than every field.

## A sentinel is no stand-in for the real host

The dispatcher answers the sentinel only. It does not keep the payload off the host the hook talks
to, because the sentinel and that host are different names and the rule list decides the real one
like any other. A caller denies the real host itself, with `denyNetwork` ahead of every rule that would
allow it. Only the hook knows its host, and it can choose another for each request, so warden has no host it
could deny. One credential usually spans every session of
its user, which is why exact routes are preferred over prefixes.

## A cancel leaves a credential's renewal running

`BrokeredResponse.answeringAfter` cancels the request it sent and never what that request waited for.
Rejected: passing the cancel on to the renewal too. Requests that come together share one renewal, so one
client that leaves would fail the others, and a provider that rotates its refresh token has already spent the
old one, so an answer nobody stores ends the login.

## The connector idle timeout stays fixed

A pending write or read fails at the connector idle timeout even while the dispatcher's idle listener
answers false, and Jetty sees a client leave only once something is pending. So the fixed five minutes
bound a slow reader and a silent uploader, and the upstream's answer and gap timeouts, up to an hour,
bound only the hook. Making the idle timeout a tunable is left for later.

## Claims with no test behind them

Every cost and outcome on this page that no test above holds is a measurement, and nothing fails
when it changes: the `priority=1` escape, the scan's cost and the `git clone --local` count,
the Landlock and `fanotify` outcomes, the five shapes the `dev` and `ino` guard missed, the `tmutil`
snapshot, the policy load's compile cost following the deny pattern set non-monotonically, and the
rejected jar guard's costs and gaps. The default's test holds that it exceeds one minute, not that it
clears any load measured.

## A comment is not a contract

See [comment-policy.md](comment-policy.md).
