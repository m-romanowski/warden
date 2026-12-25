---
title: the native programs of the session pool have no attested build
area: macos
kind: gap
target: 6.0
breaking: no
size: M
needs: [macos-session-accounts-launch, macos-session-accounts-guest-batches, macos-session-helper-open-points, macos-session-accounts-terminal-programs]
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

The jar carries a program that an administrator installs setuid. The four files on the branch were built on a
developer's Mac. `release.yml` accepts only files that the workflow `session-helper` built on `main` at GitHub, and
that workflow has never run. With the first release the numbers become binding: the revision of the helper, the
protocol and the first three lines of the contract file can never change their meaning again.

## Where

On the branch: `.github/workflows/session-helper.yml`, `release.yml`, `prebuilt/`, `released.txt`,
`released-protocols.txt`, `scripts/release.sh`, `SessionHelperReleases` and `SessionHelperBinaries` in `build-logic`.

## Task

1. Make `SessionHelperBinaries` build beside the present files and replace them only when all four are done. A build
   that stops leaves none today.
2. When the last change of a C source is on `main`, run the workflow there. The repository has to be allowed to write
   attestations.
3. Download the four files with `binaries.sha256` and compare them with a local build of the same source. They may
   differ by the version of the compiler, then say in which part.
4. Commit them, run both guest batches on exactly these files, commit `binaries.validated`. No earlier task commits it.
5. Write the line of the release into `released.txt` and `released-protocols.txt`. `release.sh` prints both and
   refuses without them.
6. Any later change of a C source means a new revision and steps 2 to 5 again. Say so in the release section of the
   documentation.

## Done when

- `release.yml` reaches the step behind the attestation on `main`.
- A changed byte in one of the four files is refused by the build, and a file from another workflow by the release.
- The examples of the released protocol are bound: a change of one of them fails the gate.

## Rejected

Building the programs in every build: the version of Apple's compiler is part of the bytes, so each update of a runner
would change them. A signature with a developer certificate: it adds nothing, since the host is trusted and the jar
already is what the administrator relies on.
