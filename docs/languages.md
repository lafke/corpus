# Language coverage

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
Unknown cases read from an unresolved provider. Their origin remains undetermined.
Syntax checks use the locked [grammars](validation.md). Structure checks reconstruct
the declared template and compare source, locations, features and entrypoints exactly.
This detects edits but cannot independently prove the template's semantics.
Statistics use the selected language's available axes. Schema version 1 is unchanged.
