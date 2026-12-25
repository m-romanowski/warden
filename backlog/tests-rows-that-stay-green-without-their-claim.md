---
title: some rows and one gate script stay green when the thing they name is broken
area: tests
kind: test
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Read in the code. The behaviour itself is right today and in part held elsewhere, but a later change could break it and nothing
would say so. Refusals that lack a control are the task `tests-refusals-without-a-control`.

1. **`BrokeredUpstreamChainTest.cancelsTheBodyOfaBodilessAnswerWhenTheProxyClosesAtItsHead`** checks only that the body was
   cancelled. The body of a 204 is cancelled whoever wins, so the row says nothing about a close that comes after the head was
   claimed. No other row that does was found.
2. **`BrokeredOutcomeTest.cancelsEveryLosingBodyWhosePublisherSleepsInSubscribeEvenWhenTheExchangeThreadWasInterrupted`** finds an
   interrupt that is delivered while the exchange thread finishes only in some runs. Nothing holds that window open.
3. **`BrokeredOutcomeTest`**, `decidesOneOutcomeWhenTheHookAnswersAtTheAnswerTimersInstantAndCancelsEveryLosingBody` and
   `answersWholeWhenTheAnswerTimerFiresBehindTheHead`, put the answer timer in a fixed order against the hook's answer. The faults
   they are for were never planted.
4. **`MacOsSessionTeardownEnforcementTest.secondLoaderSweepAnswersBusyOnTheFirstLoadersLiveRecordAndTheFlockStillRefusesAnotherProcess`**
   asserts that a sweep by a second class loader says nothing. A sweep that never looked at the record says nothing either.
5. **`MacOsLaunchKeeperEnforcementTest.survChainHintedLaunchesBesideTheBeatingSetsidChainOfaKilledHolderRefuseOnlyWithTheirTypesAndTheChainEnds`**
   prints for a launch that went through whether the old session was reclaimed first, and does not assert it. That row and
   `MacOsReleaseScanPremiseEnforcementTest` print labels such as `D23b g18` and `RV24` that point to nothing in this repository.
6. **`run-gates.sh`** counts what a gate leaves on Linux: profiles, session directories, work directories and origins. No row feeds
   these counts, and lock files under `/var/lib/warden/policy/locks`, which a killed helper leaves, are not counted at all.

## Task

1. Also expect a whole 204 at the client and the ordinary line of the exchange.
2. Add a seam that holds the thread inside `finish` while the interrupt is sent.
3. Plant one fault at a time in `BrokeredExchange` and see the rows red: the body in hand is kept when the timer won, a late
   answer's body is not cancelled, the answer timer also ends an exchange behind its head.
4. Let `SecondLoaderSweepMain` also read the directory it sweeps with `TestSweeps.lockless`, and expect `BUSY 35` for the record.
   `secondLoaderAndChildJvmSweepsAtEachCreateStepSeeNothingDeleteNothingAndFindThePublishedRecordBusy` has that read, but makes
   it outside the second loader, so it does not show what the sweep was given.
5. Assert for each launch that went through that its lines hold "Reclaimed abandoned macOS session" and a cleanup line, or that
   the row counted it as one beside a live chain. Replace the labels by words that say what the line shows.
6. Move the counting into functions that take a directory, run them over a made-up store in a test of the scripts, and add the
   lock files. A lock file of a session that still runs is no leak.

## Done when

Each turns a row red in every run: deciding the outcome without the lock, delivering the interrupt into `finish`, each fault of
step 3, an empty directory given to the sweep of 4, dropping one of the counts. No printed label needs a private note to be read.
