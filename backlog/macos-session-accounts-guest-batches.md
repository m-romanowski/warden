---
title: the release batches of the session pool have never run on the present programs
area: macos
kind: test
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-branch-onto-release]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

A release accepts the four programs only when `prebuilt/binaries.validated` names them, and `validate-binaries.sh`
writes that file only after two green batches on a real Mac. The last commit of the branch fits both scripts to protocol
6, and neither has run since. So the committed programs have never been validated: `binaries.validated` holds the digest
of other ones, and a release is refused (read). The programs for x86_64 have never run at all.

## Where

On the branch `warden-core/src/test/session-pool-guest`: `run-slice-1.sh` for install, refusals and uninstall,
`run-slice-2.sh` for the sessions, `engine.pl` that drives them, `validate-binaries.sh`, and the faults in
`warden-core/src/test/session-helper/guest-mutants`. `docs/macos-session-pool.md` says what each command answers. The step "Verify the session helper binaries' attestations and tart validation" of
`release.yml` reads the result.

## Task

1. Read both scripts against the six verbs of the tool and the examples of protocol 6 before the first run.
2. A session account changes with every session, so read the uid of a slot again before each check that names it. A
   user agent of macOS, `distnoted`, may run beside the payload under the same uid. Count the payload by its pid, not
   the processes of the uid.
3. Run both batches on a virtual Mac with macOS 26 on arm64. The first one needs a Mac that never had a pool.
   `validate-binaries.sh` checks the two outputs and writes `binaries.validated`. Do not commit that file: later tasks
   change the programs, and `macos-session-accounts-attested-binaries` validates the released ones.
4. Run both on an Intel Mac, or on arm64 with Rosetta when no Intel Mac is there, and say in
   `docs/macos-session-pool.md` which it was.
5. Run the C units for x86_64 as well. The gate has built and run them for arm64.
6. Attach both whole outputs to the pull request of this task, with the commit. They are the evidence until the released
   programs are validated.

## Done when

- Both batches end with 0 failures on arm64, `validate-binaries.sh` takes their outputs, and the pull request has them.
- A row of each fault in `guest-mutants` was seen red in them.
- The page names the x86_64 run, or `docs/limits.md` says that Intel is refused, and the install refuses there.
