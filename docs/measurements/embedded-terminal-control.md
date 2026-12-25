# Embedded terminal control, single runs

Measurements of single days on single machines, kept as they were taken and not maintained. What warden claims
today is on the other pages of `docs/`.

## Results of 2026-11-10

- Linux: selected matrix 88/88, no skips/errors, including the six control rows.
  The focused six pass again after fixture corrections. The TERM fixture now waits
  for its child before exiting, so EOF cannot race and replace the child's TERM observation.
- macOS: four direct public-control rows pass.
  Both unconfined inner-shell controls pass. Their sandbox counterparts fail. Kernel logs identify bash's
  SIGCONT to its child as denied by `(target self)`. No fixture CONT replaces it. Existing
  `SeatbeltSignalScopeEnforcementTest` rows pass: same-sandbox permits child/setsid-grandchild
  signals and refuses both a second sandbox session and an outside process. The service grants already defaults every public-launcher session to
  `same-sandbox` through package-private settings. These two public rows await the service grants and keep
  their same-run positive controls, with no fixture CONT or extra public grant.
- Wider macOS selection: 224 positions, 220 passed, three failed, one fish skip.
  Besides the two inner-shell failures, INHERIT/suspend issued outer fg but recorded neither
  CONT nor KEY before timeout cleanup. A separate repeat of all 25 inherited scenarios plus
  the two signal-scope rows passed 27/27. That repeat does not erase the missed continuation.
  That revision remained unresolved. The later forced-race correction below supersedes that status.

The inner-shell fixture compares exact terminal settings while bash executes a plain read after
fg and before shell exit. This avoids measuring readline's intentional editing modes at its prompt
and macOS terminal revocation after session-leader exit. Direct rows compare after payload exit.
The earlier Claude Code/OpenCode failures are superseded by the later bootstrap and isolated
Claude `--bare` fixture. See the [real-app results](linux-real-tui-verification.md).
These selected runs are not the complete post-merge kernel gates or the required reviews.

## Immediate foreground return

The same regression passes after the fix, and ten independent launches pass.
The wider macOS selection reports 225 positions: 222 passed, the two earlier inner-shell
rows failed, one fish skip. INHERIT, own-CONT/no-shell, bg, foreground, terminal lifetime and
restoration rows pass. These results resolve this identified missed-handoff regression. They do
not resolve unobserved detached ancestry, the dependency on the service grants or all future timing scenarios.
