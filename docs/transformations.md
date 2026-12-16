# Transformations

A transformation turns a case into a derived case that keeps the expected label. They are
metamorphic rules over the syntax tree (`ast`). A rule is not added to raise the case count: each
one states when it applies, when it does not, and what it preserves.

## The framework

`generators/transforms/base.py` defines:

- `Rule.propose(program, rng)`: choose parameters from a random stream, or return `None`.
- `Rule.apply(program, params)`: deterministic in its parameters. It rechecks every precondition
  and raises `NotApplicable` when one fails. The same call replays a recorded transformation.
- `Session`: parses the files, tags the source and sink nodes so their line numbers are
  recomputed after the edit, and commits a rewrite only if unparsing and parsing again gives the
  same tree.

`chain.derive` applies at least one structural rule, then optional surface rules in a fixed order
(structure, then names, then layout, because unparsing erases layout). Rules that do not apply
are skipped, and a derivation with no structural rule is discarded.

## Rules

Structural rules change the shape of the code; the normalized-AST hash of the result differs from
its parent's. Surface rules change names or layout only; their result has the same structure hash.

| Rule | Kind | Applies when | Does not apply when | Preserves |
| --- | --- | --- | --- | --- |
| `add-independent-statement` | structural | A function has an always-reached position and the new name is unused. | The position follows a return, raise, break or continue, or precedes a docstring. | Behavior and data flow: the statement touches only its own name. |
| `fstring-rewrite` | structural | An f-string has a replacement field and no conversion, format spec or nested f-string. | The f-string is constant or a field has `!r`, `!s`, `!a` or a spec. | The string produced. |
| `comparison-rewrite` | structural | One comparison with `<`, `>`, `<=`, `>=`, `==` or `!=` between names, constants, attribute reads or `len()` of one. | An operand calls anything else, or the comparison is chained or uses `is`/`in`. | The truth value. |
| `inline-temporary` | structural | A variable is assigned once from a side-effect free value and used once in the next simple statement. | It is the source, contains the sink, is a parameter, or the value may have side effects. | Behavior. |
| `introduce-temporary` | structural | The sink call runs unconditionally in a simple statement and its dangerous argument is a side-effect free expression that is not a bare name or constant. | No suitable argument, or the argument calls an unknown function. | Behavior. |
| `hoist-constant` | structural | A string literal of at least six characters sits alone inside a function. | It is short, a docstring, or part of an f-string. | Behavior: the constant is bound once at import. |
| `rename-locals` | surface | A local is assigned in a function without nested scopes, `global`/`nonlocal`, or dynamic scope calls (`eval`, `exec`, `locals`, ...). | It is a parameter, or part of the recorded source or sink description. | Behavior and data flow. |
| `rename-functions` | surface | A module-level function is referenced only by name or from-import, and its name appears in no string or attribute. | It starts with `_`, or another file defines the same name. | Behavior; entrypoints are renamed together. |
| `reformat-layout` | surface | The files parse. | The statement is an `elif` branch. | The syntax tree. |

"Side-effect free" is decided by a small allow-list of pure calls and operators in
`transforms/base.py` (`PURE_CALLS`, `PURE_METHODS`); anything else is treated as impure.

## Label preservation is checked, not assumed

- `apply` rechecks its preconditions, so a recorded transformation fails on a parent that does not
  satisfy them.
- Every derived case passes the same structure check as a template case: the source still reaches
  the sink arguments in `vulnerable` and `unknown` cases, still does not in `safe` cases, and the
  mitigation evidence is still present.
- `corpus validate` replays every derived case from its parent and compares files, locations and
  entrypoints byte for byte (`replay`).
- Tests sweep the rules over sampled specs and run Hypothesis properties on derived cases.

The check is a name-level dependence analysis written for these templates. It does not prove
semantic equivalence in general; see [limitations](limitations.md).

## Duplicates

Identifier-only and layout-only copies are not new cases: they share the structure hash of their
parent, and deduplication rejects them. That is why every derivation must include a structural
rule.

## Adding a rule

1. Write the tests first: preconditions, non-applicability, label preservation over the sampled
   space, determinism, replay, and the effect on the structure hash.
2. Subclass `Rule`, fill in `summary`, `applies_when`, `does_not_apply_when`, `preserves`, and
   register it in `RULES`.
3. Bump nothing else: a rule's `version` is recorded in each derived case, and a version
   mismatch makes replay fail loudly.

## Single-file profiles

Each rule requires the profile's original single-line string assignment. It evaluates
the expression once and immediately reads the same value from a fresh local carrier.
The carrier never escapes. This changes the data flow while preserving the source,
sink, control path and label, including an undetermined origin. Replay rejects other
parameters or versions. At most two separate children are emitted per parent.
Node uses an array slot and an object field.
Go uses a slice slot and a map entry.
PHP uses a keyed array and an object property.
