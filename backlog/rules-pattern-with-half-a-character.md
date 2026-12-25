---
title: a rule with an unpaired surrogate is accepted and fails later, or names another file
area: rules
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

A Java string can hold half of a UTF-16 pair, for example from a name that was cut at a fixed length. `RulePath.glob`, `literal` and
`tree` take it, although no file name can hold it. What follows depends on the place, in a deny and an allow alike. *Seen* in the text
that both profile generators make of such rules:

- In an exact path, or in a directory before the first wildcard: the launch fails with `InvalidPathException`. That is no
  `SandboxEstablishmentException`, so a catch for refused launches does not see it. The javadoc of `SandboxedProcessLauncher.launch`
  names it.
- From the segment of the first wildcard on, the JDK writes the half as `?`. On Linux the rule then names a file with a question
  mark. On macOS the `?` stands in a regular expression and makes a letter before it optional. Either way a deny holds nothing
  at the name that was meant, without a word.

## Where

`GlobPattern.requireCarryable` refuses the double quote and the NUL at this place. The claim stands in
[rule-model.md](../docs/rule-model.md#claims-with-no-test-behind-them).

## Task

Refuse it there too, with `UNSUPPORTED_RULE` and a message that names the position, since the character itself cannot be printed. A
`PathMount` and the sandbox root are a `Path` and cannot hold one, and a reason only ends in a comment of the profile. Then drop the
claim from rule-model.md and the example from the javadoc of `launch`. The exception itself stays there: a JVM whose locale is not
UTF-8 cannot encode a whole `é` either.

## Done when

A row of the kind of `everyShapeThatNoMachineCanCarryIsRefusedForTheRuleItself` refuses a lone high and a lone low half in each factory,
literal and behind a wildcard, and a whole pair such as an emoji is taken.
