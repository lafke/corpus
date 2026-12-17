# Limitations

These are known limits of 0.1.0, stated so results are not read for more than they are.

## Scope

- **Language coverage.** See [language profiles](languages.md) for supported subsets. The
  first four sections below describe the classic generators.
- **Python covers eight weaknesses and four frameworks.** Flask, Django, FastAPI and command line programs;
  the weaknesses are listed in [generation](generation.md). Many real weaknesses are not covered
  (authentication, authorization, cryptography, race conditions, business logic, memory safety,
  and everything that needs configuration or runtime state).
- **Small programs.** Cases are short and self-contained. They do not model real project layout,
  dependency resolution, build systems, third-party libraries beyond a few imports, or code size.

## Scenario generator

- Files are parsed, not compiled or type-checked. A case may not build: names of third-party
  libraries are referenced, not installed, and type annotations are not verified.
- The witness is a chain of names, not a proof of data flow, and nothing shows exploitability.
- Projects are at most a handler, a middleware, a service, a repository, a settings file and a
  dependency manifest, in the layouts `single`, `service`, `layered`, `pipeline` and `reexport`.
  The `middleware` file of the `pipeline` layout is a stage of the call chain that the handler
  calls. It is not registered with a framework, so a framework's own middleware order,
  decorators and filters are not modeled. Re-exports exist for Python, JavaScript and
  TypeScript only. A TSX case is one file: the child component is declared beside its parent.
- There are no model or utility files, no framework route files (`urls.py`, a Rails router), and
  no case has two independent inputs or two sinks. The reader and the validators look for one
  sink location, so a second sink would be unverified. These are not implemented.
- Dependency injection passes a provider as a value. No framework container is used, and no case
  routes a value through an interface with several implementations.
- Several new weaknesses have one form per language, and several are absent from a language.
  Go and Kotlin have no access control weaknesses (CWE-306, 639, 862, 863, 352); see
  [language coverage](languages.md#weaknesses-a-language-does-not-receive).
- A scenario `evaluation` split keeps a weakness and technique together, not the flows or
  layouts, which occur in every split.

## Realism

- Cases are synthetic and templated. The variety is combinatorial, not natural: names come from
  neutral pools and the idioms are those of the templates. A tool that does well here may not do
  well on real code, and the reverse.
- Derived cases are variations of a parent, not independent samples. About two thirds of the
  default suite is derived.
- The `unknown` cases are four constructed kinds (see [generation](generation.md#unknown-cases))
  and not a sample of the ambiguity in real code. Dynamic dispatch and framework-registered
  middleware are not modeled.

## Labels

- Labels are fixed by construction or by a rule that preserves them. A case is then checked in
  three ways that do not run it: structure reconstruction (the file is the declared template),
  static rules of the generator, and an independent reader that parses the files and follows
  the value without the generator's tables (`validate` prints `reading:` counts). The reader
  can confirm a vulnerable or safe label, find it unconfirmed, or contradict it. Unconfirmed is
  the answer for a weakness without a reader rule, for access checks and for a barrier it does not
  recognise. It is not a general proof of semantic equivalence or of exploitability, and it can
  disagree with a precise analyzer on subtle cases.
- `safe` means the targeted weakness is absent at the evaluated locations. Whether a mitigation
  is sufficient in every deployment is not claimed.
- No case has been reviewed by a person.

## Splits and independence

- The default `unit` grouping keeps pairs and derived cases together but does not keep templates
  apart; `group_by = "family"` or an axis mode (`framework`, `flow`, `layout`, `technique`) does,
  and `corpus stats` shows what the splits still share.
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
