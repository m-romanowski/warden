# warden-example-broker

A payload that uses a service without holding its credential. It sends plain http to a sentinel host, and a hook
outside the sandbox adds the credential. The service is a local fake, so the sample needs no network and no login.

## Run it

```
./gradlew :examples:warden-example-broker:run
```

First place the zig archive the build needs, as [the root README](../../README.md#building-from-the-source) says, and on Linux
[set the machine up](../../README.md#set-up-a-linux-machine).

## What the hook does and where

`BrokeringHook` is the class to copy.

- it compares the placeholder of this launch before anything else, in constant time, and answers 403 if it differs.
  Any program that reaches the session's proxy gets the hook's answer, and the placeholder keeps it out
- it reads the upload and then sends the head at once, before the credential is renewed and the service answered.
  Without reading the upload first, warden closes the client's connection after each request
- while it waits, warden writes `: waiting`, a line that readers of an event stream ignore. So the client sees a live
  stream, and warden notices a client that left
- it passes the service's stream on. A stream that breaks throws, so the connection ends without the last chunk and not
  as a normal end. A refusal, an unreachable service and a failed renewal become an error event in the hook's own words,
  because the status went out with the head. The hook returns after such an event, because a throw can lose it
- when the client leaves, warden interrupts the writer. That cancels the sent request and leaves the renewal running,
  because other requests share it
- it forwards an allowlist of fields. `Accept-Encoding` is not on it, or the service would answer in a coding the
  client was not told about

What a copy has to look at:

- the client never follows redirects. The JDK drops `Authorization` on one, but not a key in a field of the service's
  own, so a redirect would carry it to another host
- the service's base path is kept in front of the request's path. The route admits no query, so warden refuses a request
  with one. A route with `withQuery()` needs `request.query()` in the URI too
- the request has no timeout of its own. A silent service ends at the upstream's body gap timeout

`SharedCredential` renews once and again only after a failure. A real one also asks when the credential expires.

The payload hands the placeholder to `curl` on its standard input, not as an argument, because every local user can
list arguments.

`BrokeringHookTest` holds these without a sandbox. `WardenExampleBrokerTest` runs the sample in a real one, so it is a
kernel class and runs only in `:examples:warden-example-broker:enforcementGate`.
