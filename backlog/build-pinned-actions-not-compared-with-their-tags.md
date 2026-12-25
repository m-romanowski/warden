---
title: nobody has compared the pinned GitHub actions with the versions their comments name
area: build
kind: test
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

The workflows use actions by commit, with the version in a comment, for example `actions/checkout@11d5960a… # v4.4.0`.
The commits were read once from the list of tags and never checked by a second person. GitHub also resolves a commit
of a fork under the name of the original repository, so a wrong commit would run without a sign. `release.yml` may
write to the repository and publishes the jars.

## Where

Every `uses:` line in `.github/workflows/`, that is `check.yml`, `commit-messages.yml` and `release.yml`: `checkout`,
`setup-java`, `cache` and `upload-artifact`. `uses: ./.github/workflows/check.yml` is a local file and has no version.

## Task

1. Compare each commit with its tag: `git ls-remote --tags https://github.com/<owner>/<repository>
   'refs/tags/<version>*'`. For an annotated tag the line that ends with `^{}` counts.
2. Add a small script that does this for every `uses:` line and fails when a line has no version or another commit, local files aside.
   Run it in `check.yml` when a file below `.github/workflows` changed.
3. Without a network the script says so and fails. It is not part of `./gradlew check`, which has to work offline.

## Done when

- The script passes on the present files.
- With one digit of a commit changed it names the line and fails.
