# The comment policy

A comment is the one claim in this repository that nothing can falsify. A test fails when it stops
being true, a doc is reviewed against the code, and a comment drifts in silence.

That is not a position, it is what happened here. Comments in `ResolvedDenySpellings` and
`SpellingExpansion` both stated that a derived spelling reaches the clause passes and not the lock
passes, and that this is why the expansion costs nothing. Both generators pass every spelling to the
pinned-ancestor pass, the accessor for the derived half has no caller at all, and a comment further
down the same file said the opposite. A measured over-denial was exactly what the comment claimed was
excluded, and the comment survived the revert of the code it described.

So: **a claim about behaviour belongs in a test. Prose about the system belongs in this directory.
Where neither fits, the answer is a name, a smaller unit or a clearer structure.**

## What the gate enforces

The `commentPolicy<SourceSet>` tasks, such as `:warden-core:commentPolicyMain`, run as part of
`check`. The comment policy plugin registers one task per source set of any project that applies
`java-base`, a source set added later included, and makes `check` depend on each. A task reads each
Java file in the encoding the source set's compile task declares. Everything under a project's build
directory is generated rather than authored, so a task reads none of it, and none of it counts as
compiled or as a file the task does not read.

A task fails, naming the files or directories, in three more cases:

- the source set's compile task compiles a Java file the task did not read, so a scan that reads
  nothing cannot pass, and a Java file handed to the compile task from outside the source set's Java
  directories is named
- a resources directory is, holds or sits inside a Java source directory, and the remedy is a
  resources directory of its own
- a file of the source set is neither a `.java` file in its Java directories nor in its resources,
  including one under `src/<set>/kotlin`, `groovy` or `scala` and one its excludes would hide. The
  failure says: "A source set's Java directories hold Java alone. For a resource, move it to the
  source set's resources directory. For a source in another language, write it in Java or teach the
  scanner that language first."

`build-logic/src/test/kotlin/.../CommentPolicyPluginFunctionalTest.kt` holds each of these on fixture
builds, the budget of 8 lines below, the declared encoding and the build directory left unread
included, and `CommentPolicyTest` holds the first two failures as the report renders them.

| comment | budget |
| --- | --- |
| javadoc on a `public` or `protected` declaration of a public type | 8 lines of prose, not counting blank lines or `@` tag blocks |
| every other comment, in main and in tests alike | none |

Exported javadoc keeps a budget because it ships to Maven Central in the javadoc jar and is what a
caller reads in an IDE. 8 lines leaves the API's own terse javadoc alone, most of it one line long,
and refuses the blocks that had grown into essays.

Everything else is refused outright rather than held to a short budget. A budget is gameable by
splitting one comment into several, and a short allowance reads as an invitation to explain every
line. A claim worth making is worth a test that fails when it stops being true, and a
reason worth recording goes in this directory.

The scanner skips string literals, char literals and text blocks, so a comment marker inside one is
not a comment. `build-logic/src/test/kotlin/.../CommentScannerTest.kt` is where that is pinned.

## Source never cites the documentation

A page cites the test that holds its claim. The Java sources of a source set never cite a page,
because that citation drifts when the page changes and nothing fails.

The same tasks refuse a reference in every comment of those sources, and in every string literal and
text block after decoding it as javac does:

- `README` in any case as a word, unless it is the stem of a file with another extension, so a
  fixture named `readme.txt` or `README.md.bak` is data
- `docs/` where a path starts or behind a leading `./`, read from a comment with its delimiters
  removed. Those are the whole run of `/` and `*` a comment or each of its line comments opens with,
  so `//docs/`, `///docs/` and `/***docs/` count, and on every later line of a block comment a gutter
  of whitespace and then any run of `*`. In a literal without whitespace `docs/` counts only where
  some `.md` name follows it anywhere later in the literal, so `docs/**` and `classpath:docs/x` are
  fixture data and `docs/guide.md` is refused
- inside a URL of any `scheme://`, a path segment named exactly `docs`, where a segment ends at the
  end of the URL or at the first character that is not unreserved or percent-encoded, once trailing
  sentence punctuation is removed. The path starts after the authority, so a host named `docs` is
  not a segment, and a percent-escape of an unreserved character is decoded first, so `%64ocs` is
  `docs`. An escape of any other character stays as written, because decoding `%2F` would change
  what the URL names
- the word `docs` in a comment, or in a literal that holds a character Kotlin's `Char.isWhitespace`
  accepts, which leaves out U+0085. A literal without whitespace is data
- the file name of any page under `docs/` or at the root, read from the tree at build time, unless
  another extension follows it

A unicode escape is refused anywhere in a Java file, because javac decodes it before it reads anything
else and a scanner of the source text cannot see what it means. A reference has no fingerprint, so
the ledger cannot keep one.

What the rule cannot see:

- a reference split across concatenated literals, or across a format string and its arguments
- one assembled from char literals
- a word spelled with HTML entities, tags or inline tags inside javadoc
- `docs/` behind another path segment or inside another name, such as `../docs/` or `my-docs/`,
  which is read as a path rather than a citation. `my-docs/x` names some other directory and is data
  on purpose
- a reference by meaning, with no token at all
- a word spelled with a homoglyph, such as U+043E, the Cyrillic small o, in place of the o of
  `docs/`, or broken by an invisible character such as U+200B, the zero-width space, `docs` between
  underscores, which reads as part of a name, and a URL written without its scheme, such as
  `github.com/o/warden/tree/main/docs`
- a file in a Java source directory that one of Gradle's default excludes hides, such as
  `notes.txt~` or `.gitattributes`, which no rule of the task reads
- a Java source of another included build, since only the projects of this build apply the policy
- any file that is not a Java source of a source set: build scripts, shell scripts, YAML, resources,
  and the Kotlin of `build-logic`

`build-logic/src/test/kotlin/.../DocumentationReferencesTest.kt` pins the first four refused shapes,
the unicode escape, the page name shape for the names it is given, and the first six shapes the rule
cannot see. `CommentPolicyPluginFunctionalTest` pins that the page names come from the root build's
`docs/` tree and root pages, and that a file a default exclude hides passes. `CommentPolicyTest`
pins that the ledger keeps no reference. The last two bullets are statements of scope, and no test
pins them.

## Keeping one against the policy

`config/comment-policy-approved.txt` takes a fingerprint and a reason, one per line. The gate prints
the fingerprint of every violation.

The fingerprint is taken over the comment's words with its delimiters and layout removed, so
reformatting a kept comment does not ask for the reason again, and **changing what it claims does**.

## Running it

```
./gradlew :warden-core:commentPolicyMain
./gradlew check
```
