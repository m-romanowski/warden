# Documentation

The root [README](../README.md) lists these files and what each is for. This page is the contract they
are written to.

## What a page is for

Two questions, and nothing else: **why this and not that**, a decision and what it was chosen over,
and **what will bite you**, a limit, a cost, a shape that looks enforced and is not. The tests are the
documentation of behaviour, so a page does not restate what a generator emits or a check refuses. A
page past a screen or two has become a catalogue.

## Every claim names the test that holds it

A paragraph that says what the code does carries a blockquote naming the test methods that would fail
if it stopped being true:

```
> `carriesTheReadDenyAtTheNameTheKernelMediates`, `locksTheDerivedNameInBothForms`
```

A matrix row is cited by its name beside its test class, and a name in backticks that is not a test
method is written qualified, such as `SandboxTimeouts.withPrivilegedCommand`, so the check of the build
does not read it as one.

A claim with no test is not written as though it were held. It goes in that document's
**Claims with no test behind them** section instead, which says what a test would assert and which
kernel it needs. Those sections are the most useful part of these documents, because they are the
only place a reader learns what warden has not proved.

The build reads the quotation blocks. A lowerCamelCase name, a `Class.row` or a test class in backticks
there has to be declared in the test sources of the build, `Class.row` in that class, or
`:build-logic:test` fails and names it. Three things it does not read: a name outside a quotation block,
a matrix row or a Kotlin row whose name holds spaces, and whether a cited test holds the sentence it is
cited for. So a rename is caught, and a row that was rebuilt under a new name still asks for the
paragraph above it to be read again.

> `DocumentedRowsTest`

## What does not belong here

- **a measurement narrative.** "Measured, eight of nineteen launches leaked" is the history of
  finding something out. Write the behaviour it established, and let the test carry the evidence
- **a changelog.** What a previous version did, or what replaced it, belongs in the commit that
  changed it
- **a restatement of the code.** If a sentence only says what the next five lines say, delete it
- **a semicolon.** Commas and full stops instead, in every document and commit message here

## Measurements

[measurements/](measurements/) holds logs of single runs. Nobody maintains them, and no page rests a claim on one without
saying so. The build reads their quotation blocks and links like those of every other page, so a row that is renamed is
renamed there too.

## Why the code carries no comments

[comment-policy.md](comment-policy.md) has the rule and the case that produced it: two files stating
that a derived spelling never reaches the lock passes, while both generators pass every spelling to
that pass, and a measured over-denial that was exactly what the comment claimed was excluded. The
comment outlived the revert of the code it described.

A claim worth making is worth a test that fails when it stops being true.
