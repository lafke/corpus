# Language coverage

There are two generators. The classic one writes single-file cases for Python and four further
languages, described first; its default suites do not change. The
[scenario generator](generation.md#scenario-generator) covers ten languages and is described at
the [end](#scenario-generator-coverage).

Choose one language per run. The default suite still generates Python 3.10.
Each additional language has a suite of the same name with 160 units.
Use a smaller limit when filtering. Counts below are distinct base pairs before
unknown cases and derivations. They measure template combinations, not independent findings.

```bash
uv run corpus list --language typescript
uv run corpus generate --suite typescript --framework nextjs --limit 24 --out data/routes
uv run corpus generate --language javascript --framework none --limit 12 --out data/node
uv run corpus stats data/routes
```

| Language | Framework keys | CWE numbers | Pairs |
| --- | --- | --- | ---: |
| Python | flask, django, fastapi, none | 89, 78, 22, 79, 601, 918, 95, 502 | 328,960 |
| TypeScript 5 | express, hono, nextjs, fastify, none | 89, 78, 22, 79, 601, 918, 95 | 792 |
| JavaScript ES2022 | express, hono, nextjs, fastify, none | 89, 78, 22, 79, 601, 918, 95 | 792 |
| Go 1.22 | net-http, gin, echo, none | 89, 78, 22, 79, 601, 918 | 528 |
| PHP 8.2 | laravel, symfony, none | 89, 78, 22, 79, 601, 918, 95, 502 | 528 |

For each added language, each HTTP framework supports every listed weakness.
The framework-free command line (`none`) omits HTML responses and redirects
(CWE-79 and CWE-601). Each supported combination has one query or argument source,
four flows, three control paths (straight, nonempty, length bound) and optional
trimming, giving 24 pairs. See [generation](generation.md) for Python's axes.

## Node

Express and Fastify use request and reply objects, Hono uses Context and Next.js
uses an App Router GET handler. TypeScript includes typed tuples and generic helpers.
JavaScript uses object destructuring and closures. Both include direct and array callback flows.
Pairs compare PostgreSQL binding, argument vectors, an encoded file segment, HTML
escaping, fixed URL origins or parsing data instead of evaluating code. No native
object deserializer with a defensible CWE-502 pair is assumed. JSX and TSX are excluded.

## Go

Use `--suite go` and `--framework net-http` for net/http. Gin and Echo use their
context query APIs. The CLI reads os.Args. Flows include pointers, structs,
closures and direct assignments. Templates use database/sql with PostgreSQL
placeholders, os/exec, os.ReadFile, net/http and framework-specific response writers.
The database handle is supplied by the application. There is no built-in eval,
and decoding data alone does not establish CWE-502, so both are omitted.

## PHP

Use `--suite php` for Laravel, Symfony and CLI functions. The request APIs use
Laravel query access and the Symfony query bag. Flows include references, keyed
destructuring, arrow functions and plain assignments. Pairs cover PDO binding,
POSIX shell arguments, local file paths, URL streams, HTML and redirect responses,
eval and object deserialization. Assume a configured PDO handle, URL wrappers
enabled for HTTP and the usual UTF-8 response encoding. CWE-502 describes accepting
untrusted serialized objects. It makes no assumption about available gadget chains.

## Boundaries

Single-file handlers are analysis fragments. No server, database, package installation,
type checking or execution is needed. HTTP labels assume the recorded handler receives
a string query and HTML is interpreted as HTML. Command line arguments are untrusted.
Unknown cases of the classic generator read from an unresolved provider. Their origin remains
undetermined. The scenario generator names a reason for each (see [generation](generation.md#unknown-cases)).
Syntax checks use the locked [grammars](validation.md). Structure checks reconstruct
the declared template and compare source, locations, features and entrypoints exactly.
This detects edits but cannot independently prove the template's semantics.
Statistics use the selected language's available axes. Schema version 1 is unchanged.

## Scenario generator coverage

`csharp`, `java`, `kotlin`, `ruby` and `tsx` exist only here. For the other languages, select it
with `--generator scenario`. `corpus list --generator scenario --language java` shows a
language's values.

| Language | Frameworks | CWE numbers | Pairs |
| --- | --- | --- | ---: |
| Python 3.10 | flask, django, fastapi, websockets, none | 22, 78, 79, 89, 90, 95, 306, 327, 328, 338, 347, 352, 362, 400, 501, 502, 601, 611, 614, 639, 643, 862, 863, 918, 943, 1004, 1333 | 2,709,024 |
| TypeScript 5 | express, fastify, hono, nextjs, ws, none | as Python | 3,567,544 |
| JavaScript ES2022 | express, fastify, hono, nextjs, ws, none | as Python | 3,567,544 |
| TSX 5 | react | 79, 95, 601 | 15,744 |
| Go 1.22 | net-http, gin, echo, gorilla, none | 22, 78, 79, 89, 90, 327, 328, 338, 347, 362, 400, 601, 614, 918, 1004 | 1,282,520 |
| PHP 8.2 | laravel, symfony, none | 22, 78, 79, 89, 90, 95, 306, 327, 328, 338, 347, 362, 501, 502, 601, 611, 614, 639, 643, 862, 863, 918, 943, 1004 | 1,257,856 |
| Java 17 | spring, servlet, none | 22, 78, 79, 89, 90, 306, 327, 328, 338, 352, 362, 400, 501, 502, 601, 611, 614, 639, 643, 862, 863, 918, 1004 | 1,050,120 |
| C# 12 | aspnet, none | 22, 78, 79, 89, 90, 306, 327, 328, 338, 362, 400, 502, 601, 611, 614, 639, 643, 862, 863, 918, 1004, 1333 | 717,120 |
| Kotlin 2.0 | ktor, spring, none | 22, 78, 79, 89, 90, 327, 328, 338, 362, 400, 502, 601, 614, 643, 918, 1004 | 939,064 |
| Ruby 3.3 | rails, sinatra, none | 22, 78, 79, 89, 90, 95, 306, 327, 328, 338, 347, 362, 400, 501, 502, 601, 611, 614, 639, 643, 862, 863, 918, 1004 | 1,273,360 |

The pair counts are combinations of axes. They are not independent findings, and some
combinations render the same code and are dropped as duplicates. Not every framework of a
language has every listed weakness: cookie, session and access control sinks exist only in the
frameworks that express them.

### Weakness conditions

`corpus/generators/scenario/catalog.py` records, for each weakness, the name from CWE 4.21, the
condition that a `vulnerable` member satisfies and the limits of the label. Weaknesses that do
not depend on where a value comes from, such as a weak hash or a cookie without an attribute,
have `features.taint` set to `false`.

CWE-306, 639, 862 and 863 can describe one unguarded operation. Each has its own program: the
file names the check that decides the weakness (an authentication check, an owner comparison, a
role check), so the four do not render the same code. Content and structure hashes are scoped by
weakness, so a file that two weaknesses did share would be kept once under each. A sample of
17,509 generated cases held no program under two weaknesses. CWE-614 and CWE-1004 can describe
one cookie. They share a split group, so that program never lies in two splits.

### Weaknesses a language does not receive

| Weakness | Languages | Reason |
| --- | --- | --- |
| CWE-306, 639, 862, 863, 352 | Go, Kotlin | Go has no framework-independent way to read an authenticated principal in static code, and the Kotlin frameworks here (ktor, spring) express it through plugins or annotations that a fixture cannot show as the decisive line. No case is added until a static fixture can state the answer. |
| CWE-1333 | Java, Kotlin, Ruby, PHP, Go | The runtime prevents the weakness (see `EXCLUDED` in `catalog.py`). |
| CWE-400 | PHP | `memory_limit` ends a request that allocates too much. |
