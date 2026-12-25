# Security

## Report a weakness

Report a way out of the sandbox, or anything else that lets a payload do what the rules refuse, in private: open the
[Security tab](https://github.com/m-romanowski/warden/security) of this repository and choose "Report a vulnerability".
Open no issue and no pull request for it, both are public.

First look into [docs/limits.md](docs/limits.md). It states what warden is known not to hold. What stands there needs no
private report.

Say in the report:

- the version of warden, the system with its version, and the JDK
- the launch request: the rules, the mounts and the terminal mode
- what the payload does, as a program or commands that show it, and what it reached
- what you expected to refuse it

## Versions

Only the newest release gets fixes.
