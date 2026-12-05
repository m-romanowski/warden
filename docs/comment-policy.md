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

## Tests carry no assertion description

A test says what it tests in its name and lets its assertion carry its own evidence: a diagnostic a
message used to carry becomes the subject of an assertion. The rule guards against habit, not against
a test author who sets out to get past it. What it refuses, AssertJ's descriptions and custom
messages, JUnit's messages, an `AssertionError` of any type built with a message, every JUnit 4 and 3
assertion, and a `Condition`, `Description` or `ErrorMessageFactory` of the test's own, is held by
test names rather than listed here.

> `AssertionDescriptionsTest`, `KernelTestsPluginFunctionalTest`, `AssertionDescriptionCheckTest`

**Where it runs, and why there.** Each compile task of a test source set, Java and Kotlin, checks the
classes it has just compiled, inside the compile task, so `-x` cannot skip the check without skipping
the compile, and it deletes each class it refuses, so a test task run without that compile cannot run
one. The checkers this was compared with attach per source set too, reading only that unit's own
output and resolving types on its own compile classpath: SpotBugs, PMD and Forbidden APIs as separate
tasks, Error Prone inside the compile, as here. A check on the `Test` task, the earlier design, needed
state across projects to tell test classes from production ones, and that state broke `--parallel`
builds and reran every test task after any main change. Types are looked up on the source set's own
compile classpath. The check's own classes, in `build-logic/assertion-check`, are its only declared
input, yet any `build-logic` edit still reruns every compile task the check runs in, `main`'s
included, and every test task and process start task, because Gradle fingerprints the class loader of
every task action and the plugin's classes share one. A separate check task per source set would leave the compiles alone after such an edit,
and could be skipped with `-x`, which is why it was not chosen.

**Which source sets are test code.** A source set other than `main` is test code when a `Test` task
of the same project runs its classes through `Test.testClassesDirs` or has its classes directories or
its jar on its classpath, test fixtures, a feature variant under any name and a source set added to
`Test.classpath` among them. A source set no `Test` task uses, a multi-release `java21` or a
`release17` recompile, is production code. Deciding it from declared dependencies instead would
resolve nothing, and was tried and reverted, because it missed a feature named unlike its source set
and a source set added to a classpath directly. `main`'s compile checks only the classes that declare a JUnit test
method, found through any chain of meta-annotations on `@Test`, `@TestTemplate`, `@TestFactory` or
`@Testable`, because production code may throw `AssertionError("unreachable")`. A Kotlin line the
class's SMAP maps to an owner class another source set of the project compiled, a `main` inline
function, is only looked up, and the lines of the class's own file entry are always checked. A
refusal in a class Kotlin regenerated from an inline function is named at the file and line the
lambda was written on. An inner, local or anonymous `AssertionError` built from a cause alone passes,
and an anonymous class's arguments are decided where it is constructed. Groovy
and Scala test sources are refused before they compile, because the rule reads calls by the method
they resolve to, which a Groovy call names only when it runs.

**Decisions that can be revisited.** The rule decides on the method a call resolves to, not on how
it is spelled, so every Java and Kotlin spelling of a refused call is refused and a lookalike passes.
An argument whose only source is a constant `null` is no message, and a cause is no message. JUnit's
`Assumptions` keep their messages, because an assumption skips rather than fails.
`AbstractAssert.withRepresentation` stays allowed, because a representation formats values. AssertJ
methods that take a `Description` the assertion already holds stay allowed, because the only ways to
build one from prose are refused.

What will bite you:

- A `Test` task of the project whose classpath cannot be resolved fails the compile of the project's
  other non-`main` source sets, because deciding whether each is test code resolves that classpath.
- A test file with the same name and package as a `main` file, in a class Kotlin regenerates from a
  test inline function, has its lines attributed to `main`'s owner class and passes.
- In `main`, only classes that declare a test method are read, so an anonymous or nested class inside
  a `main` class's test method passes, and so does a `main` Groovy class with a test method.
- Only the project's own `Test` tasks decide what is test code. A source set only another project's
  `Test` task uses, through a `testSupport` feature variant or a `Test.testClassesDirs` pointing at
  it, is not checked.
- Classes no checked compile produced are not read: a prebuilt `.class` in resources, a source set
  packaged by a custom `Jar`, `Copy` or `Sync` task onto a test classpath, an artifact transform's
  output, an included build, or a jar from outside the build.
- A call through an interface the test declares, through reflection, or through a method handle built
  at run time, and the message API of a library not named above, pass.
- An `AssertionError` or an opentest4j failure built with the text "Assertion failed", Kotlin's own
  message for a bare `assert`, passes, so a bare Kotlin `assert` given that literal passes too.
- Any other exception a test builds with prose passes, because a test builds exceptions as test data.
- A `null` reaching a message through a field, a return value or an array counts as a message.
- The constructors of AssertJ's `NaturalOrderComparator`, `ComparatorBasedComparisonStrategy`,
  `PredicateDescription` and `AssertJMultipleFailuresError` are refused by their parameter names
  although their text describes no assertion of the test's.
- A line Kotlin inlined from another project's `main` inline function is checked as the test's own.
- A refused test compile blocks the `:checkstyleTest` task, which needs the compiled classes, even under
  `--continue`.
- A class compiled for a newer Java than ASM 9.11.1 reads, Java 28, fails the compile that made it,
  `main`'s included.
- A main change reruns the test tasks of the projects that depend on that project, as any compile
  change does, and no others.
- `build-logic`'s own `main` is not checked, because the check is built from it.

## Claims with no test behind them

- **That `--configure-on-demand` gives the same verdict.** Nothing the check reads crosses a project,
  so it should. A test would run a multi-project fixture with and without the flag and compare.
- **A toolchain newer than the JDK Gradle runs on.** A call into an API only the newer JDK declares
  should fail as undecided, because the check looks JDK types up in the JDK Gradle runs on. A test
  needs a second JDK installed.
- **Scala.** The refusal is held on a stand-in task named `:compileTestScala`, because the fixtures
  resolve no Scala compiler offline. A real `ScalaCompile` was run by hand only.
- **The cost.** About 0.14 s on `warden-core`'s test compile, measured by hand, not by a test.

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
