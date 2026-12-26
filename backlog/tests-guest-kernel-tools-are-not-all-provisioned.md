---
title: guest provisioning omits programs the kernel gate starts
area: tests
kind: gap
target: 5.1
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

Read in scripts/linux-guest.yaml, only the JDK, gcc, bubblewrap, socat, AppArmor and rsync are explicitly installed.
Kernel rows also start Python, Node, wget, tmux, Vim, less, iproute2, FUSE tooling, OpenCode and Claude Code.
Read in macOS provisioning, the payload script installs its pinned runtimes and probes. It does not install tmux,
wget or the generic Node executable. Keg-only Node 24 does not supply the generic path used by other rows.
These are omissions from explicit provisioning, not proof of absence from an image. Local guests depend on their image
and manual setup. Measured in the supplied GitHub macOS 26.7.3 XML, six terminal boundary rows lack tmux. On GitHub
ubuntu-26.04, six TUI rows lack OpenCode or Claude Code and one host-tools row lacks fuse-overlayfs. Other programs
started by the Linux rows work. The workflow adds only fuse-overlayfs, fuse3, tmux and the two applications on Linux,
and tmux on macOS, beside its existing packages and payload provisioning.

## Where

scripts/linux-guest.yaml, scripts/provision-macos-vm.sh, scripts/provision-macos-test-payloads.sh,
.github/workflows/check.yml, docs/real-kernel-validation.md, `TerminalBoundaryEnforcementTest`,
`LinuxRealTuiEnforcementTest`, `LinuxTerminalEnforcementTest`, `HostToolsEnforcementTest`,
`OsSandboxedProcessLauncherProxyRouteTest`.

## Task

1. Make guest provisioning explicitly supply the required programs listed on the validation page.
2. Install OpenCode and Claude Code as `.github/workflows/check.yml` does, in the same versions, from archives with a checked sum
   and for the architecture of the guest. Print both versions before the gate, without a login or configuration.
3. Keep extra interactive shells optional. Missing required tools must fail provisioning before the gate.
4. Recreate both guests and run the whole gate without manual package installs.

## Done when

A fresh Linux guest and a fresh macOS guest each run every admitted class with their required programs present,
and the validation page describes exactly what provisioning supplies and what remains a machine prerequisite.
