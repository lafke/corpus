# Limitations

These are known limits of 0.1.0, stated so results are not read for more than they are.

## Scope

- **One language.** Only Python (syntax checked against 3.10) exists. Other languages are
  design targets, not features.
- **Eight weaknesses and four frameworks.** Flask, Django, FastAPI and command line programs;
  the weaknesses are listed in [generation](generation.md). Many real weaknesses are not covered
  (authentication, authorization, cryptography, race conditions, business logic, memory safety,
  and everything that needs configuration or runtime state).
- **Small programs.** Cases are short and self-contained. They do not model real project layout,
  dependency resolution, build systems, third-party libraries beyond a few imports, or code size.

## Realism

- Cases are synthetic and templated. The variety is combinatorial, not natural: names come from
  neutral pools and the idioms are those of the templates. A tool that does well here may not do
  well on real code, and the reverse.
- Derived cases are variations of a parent, not independent samples. About two thirds of the
  default suite is derived.
- The `unknown` cases are one kind (a value from an unresolved import) and not a sample of the
  ambiguity in real code.

## Labels

- Labels are fixed by construction or by a rule that preserves them, and checked by a
  name-level dependence analysis written for these templates. The analysis is not a general proof
  of semantic equivalence or of exploitability. It can disagree with a precise analyzer on
  subtle cases.
- `safe` means the targeted weakness is absent at the evaluated locations. Whether a mitigation
  is sufficient in every deployment is not claimed.
- No case has been reviewed by a person.

## Splits and independence

- The default `unit` grouping keeps pairs and derived cases together but does not keep templates
  apart; only `group_by = "family"` does.
- A public corpus is not a held-out evaluation; the holdout mechanism helps only while its key
  and data stay private.

## Tooling

- The integration with the public `lafke sast` command was run on a few cases as a hand-off
  check, not as a benchmark. No other tool has been tried.
- The export layouts are descriptions of this corpus. No benchmark runner has been verified to
  read them.
- Parquet export and Hugging Face upload are not implemented, and nothing is uploaded anywhere.
- Validation is single-process.

## License

The cases are licensed under Apache-2.0, which allows broad reuse, including by tools and models
that may later be tuned on them. That is why a public corpus is not a held-out evaluation; see
[data governance](data-governance.md).
