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
method is written qualified, such as `SandboxTimeouts.withPrivilegedCommand`, so the check below does
not read it as one.

A claim with no test is not written as though it were held. It goes in that document's
**Claims with no test behind them** section instead, which says what a test would assert and which
kernel it needs. Those sections are the most useful part of these documents, because they are the
only place a reader learns what warden has not proved.

Before committing a change here, run the check below. It reads every backticked lowerCamelCase name of
thirteen characters or more on each page as a test method and lists the ones no test file declares,
Java or Kotlin, in any test source set of the build, `build-logic` included, so a page you changed
should print `missing: none`. A name it lists that is not meant as a test, such as a task or a field,
is spelled wrongly for this contract: write it qualified, as above. The check does not read whether a
cited test holds the sentence it is cited for.

```
python3 - <<'PY'
import glob, io, re
methods = set()
for path in glob.glob('**/src/test/**/*.java', recursive=True) + glob.glob('**/src/test/**/*.kt', recursive=True):
    for line in io.open(path, encoding='utf-8'):
        m = re.match(r'\s*(?:static\s+)?(?:public\s+)?(?:void|fun)\s+([a-zA-Z][A-Za-z0-9]*)\s*\(', line)
        if m and 'private' not in line:
            methods.add(m.group(1))
for doc in sorted(glob.glob('docs/*.md')):
    cited = set(re.findall(r'`([a-z][A-Za-z0-9]{12,})`', io.open(doc, encoding='utf-8').read()))
    absent = sorted(n for n in cited if n not in methods)
    if cited:
        print(doc, 'cited:', len(cited), 'missing:', absent or 'none')
PY
```

## What does not belong here

- **a measurement narrative.** "Measured, eight of nineteen launches leaked" is the history of
  finding something out. Write the behaviour it established, and let the test carry the evidence
- **a changelog.** What a previous version did, or what replaced it, belongs in the commit that
  changed it
- **a restatement of the code.** If a sentence only says what the next five lines say, delete it
- **a semicolon.** Commas and full stops instead, in every document and commit message here

## Why the code carries no comments

[comment-policy.md](comment-policy.md) has the rule and the case that produced it: two files stating
that a derived spelling never reaches the lock passes, while both generators pass every spelling to
that pass, and a measured over-denial that was exactly what the comment claimed was excluded. The
comment outlived the revert of the code it described.

A claim worth making is worth a test that fails when it stops being true.
