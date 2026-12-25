---
title: on macOS every program of the machine can use the proxy of a session
area: macos
kind: limit
target: later
breaking: no
size: L
needs: [macos-session-accounts-launch]
checked: v5.0.0
---

## Fact

On macOS the proxy of a session is a TCP port on loopback and asks no client who it is. Every program of every local user
can reach the hosts the rules allow, has the caller's `NetworkAskHandler` asked, and gets the answers of a brokered
upstream. On Linux the proxy is a Unix socket that only the user and root reach. *Stated* in
[limits.md](../docs/limits.md#who-can-reach-a-brokered-upstream) and held by
`anyClientThatReachesTheProxyGetsTheHooksAnswerWithoutTheKeyOfThePayload`.

For a brokered upstream the remedy is left to each caller: put a random value into the payload's configuration and compare
it in the hook. Every caller has to build that again, and one that forgets it notices nothing.

## Where

- `SandboxProxyServer`, `BrokeredUpstreamHandler`, `SandboxProxyEnvironment`
- `ProxyListener` for the two transports
- [network-egress.md](../docs/network-egress.md#a-brokered-upstream) with the present remedy

## Task

Find a way by which warden binds a request to its session. Candidates, none tried:

- **The owner of the client's socket. Look at this first.** With `macos-session-accounts-launch` each session has an account of
  its own, so the uid alone would tell its programs from every other one, without support by the client. To be found out: how
  the proxy reads that uid for a connection it has accepted, and for how long the answer holds. Two ordinary users are enough
  to measure that, so it can begin before the accounts are there.
- **Proxy authentication.** A random name and password in the proxy variables, 407 without them. curl, Python and Node take
  credentials from the variable. Which clients do not has to be measured with the ones in
  [macos-seatbelt.md](../docs/macos-seatbelt.md#what-a-payload-loses), the JVM first.
- **A random label in the name of the sentinel**, for brokered requests alone. It needs no support by the client. The name
  stands in lines and logs, so it must not be written there.
- **The peer's process**, read from the socket table. A look at the connection comes after its start, and a process can pass
  its socket on. That weakness has to be judged first.

The secret must not lie in the arguments of a process, `ps` shows them to every user. A process of the same user can read
more than another user can, so say for each candidate against whom it holds.

## Done when

A program outside the session, first of another user and then of the same one, gets a refusal and no answer of the hook, or
the limits page says why it stays open. A caller of the present release has to change nothing.
