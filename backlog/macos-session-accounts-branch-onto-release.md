---
title: the session pool lies on a branch that does not fit the release
area: macos
kind: gap
target: 6.0
breaking: no
size: M
needs: []
checked: v5.0.0, feature/session-uid-4a@a486fdae
---

## Fact

`feature/session-uid-4a` began before the last weeks of 5.0. The release later took the pool out, because no launch
used it. **A plain merge of the release deletes pool files without a word**, since git takes the removal as the newer
will. When the release reaches `main` as a squash, there is no removal commit that could be reverted.

**Built on the branch:** install, repair and uninstall of the pool, the helper with `keep`, `launch` and `reap`, the
lines of protocol 6, the check of the installation in Java with the text of each refusal, the four programs for arm64
and x86_64, the page.
**Held by tests:** about 150 C units on models of the disk, the directory service and the process table, and about
2500 deliberate faults that each have to turn one case red.
**Measured on a virtual Mac, macOS 26.6.2 on arm64:** after a kill or a hard stop the command finished, 34 of 34.
**Not built:** nothing in a launch uses the pool, and nothing gives the session account access to the user's files or
terminal.

## Where

Only the branch has `warden-core/src/main/session-helper`, `session-pool` beside it, their tests, the Java classes
`MacOsSessionPoolContract`, `SessionPoolCommand`, `Pool*`, `Keep*`, `Keeper*`, `Helper*`, `ReapAnswer`,
`ContractSlot`, `HostSetupDirectory`, the build classes `SessionHelper*`, `SessionPoolResources` and
`SessionProtocolExamples`, the two `*-macos-session-pool.sh` scripts and `.github/workflows/session-helper.yml`.

## Task

1. **The maintainer does this task**, the branch at a486fdae (merge base 90e9d7dd) and its history are not public. Keep it
   under a tag that is not pushed. Make a new branch from v5.0.0.
2. Take every file that only the old branch has, about 3680, as it is. **Leave out** `GuardOutlet.java`,
   `scripts/verify-terminal-round7.sh` and, directly under `docs/`, `linux-real-tui-verification.md`,
   `linux-terminal-measurements.md`, `macos-process-ownership-measurements.md`, `macos-terminal-verification.md`.
3. Bring the shared files over with the difference between the merge base and the branch, `git apply --3way`:
   `README.md`, `docs/decisions.md`, `docs/limits.md`, `build-logic/build.gradle.kts`, `scripts/release.sh`,
   `AssertionDescriptionScriptFunctionalTest`, `KernelTestsPluginFunctionalTest` and `SystemCommandStub.java`.
4. Put back by hand what the removal took: the session helper plugin in `warden-core/build.gradle.kts`, the
   `sessionHelper` plugin block in `build-logic/build.gradle.kts`, `.gitattributes`, and in `release.yml` the
   attestation check with `attestations: read`.
5. Keep the paragraph of `docs/limits.md` about a process that outlives its close, until launches use the pool.
6. Before the push, take the private plan out: "slice", `su1`, `su2`, "§", "the spec" and the fixed homes in
   `session-pool-guest`, "K5", "K6", "su-" in `xnu-audit.md`, "V4A-" in `m15.md`, `b06/README.md`, "phase" in `mutants/`.
   Then correct the names in `SessionHelperPlugin.kt`, `test_reap_reader.pl` and the tasks here.

## Done when

- The difference between the old and the new branch over the pool's own paths is what 6 changed.
- The jar of `warden-core` holds `session-pool/bundle` with four programs and `binaries.sha256`.
- A search for the words of 6 finds none. `check` and `sessionHelperGate` pass on a Mac, and `check` passes on Linux.

## Rejected

Merging the release into the branch, or a rebase without the pool files put back first: they lose files or stop at once.
