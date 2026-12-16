# Data card: Lafke corpus

This card describes the data that Lafke corpus generates. The corpus is generated on demand,
not distributed in this repository; only `samples/` is committed. Numbers below are for the
default suite at version 0.1.0.

## Summary

Synthetic source examples with expectations about one targeted weakness each, for evaluating
static analysis and vulnerability detection tools. They are not training data.

| | |
| --- | --- |
| Languages | Python by default, plus [language profiles](docs/languages.md) |
| Weaknesses | CWE-89, CWE-78, CWE-22, CWE-79, CWE-601, CWE-918, CWE-95, CWE-502 |
| Frameworks | Flask, Django, FastAPI, command line programs |
| Default suite | 160 units, 1,008 cases, 1,257 files |
| Labels | 480 `vulnerable`, 480 `safe`, 48 `unknown` |
| Label basis | 320 construction, 640 preserved by transformation, 48 undetermined |
| Origin | 336 written by templates, 672 derived by transformations |
| Human-reviewed | 0 |
| Splits | `development`, `regression`, `evaluation` (60/20/20 of units); `holdout` only with a private key |
| License | Apache-2.0; see [LICENSE](LICENSE) |

The opt-in [scenario generator](docs/generation.md#scenario-generator) covers ten languages and
[more weaknesses](docs/languages.md#scenario-generator-coverage). Its cases are not part of the
numbers above. [Configuration fixtures](docs/iac.md) are a separate corpus of 46 cases.

## Intended use

Measuring how well a static analysis tool finds, and does not report, a weakness in small
programs; comparing tools on contrast pairs; regression testing of one tool's changes.

Not intended for: training models or tools, estimating performance on real-world code,
claiming that a tool is secure, or any use that treats a score on a public corpus as an
independent result.

## How the data is made

A deterministic generator writes each contrast pair from a template, derives further cases by
label-preserving transformations, and verifies each case before writing it. See
[generation](docs/generation.md), [transformations](docs/transformations.md) and
[validation](docs/validation.md). No language model, network or real project code is involved.

## Labels

`vulnerable`, `safe` and `unknown`, each with a stated basis. Labels come from construction or
from a rule that preserves them and are never read from a tool. `safe` means the targeted
weakness is absent at the evaluated locations. `unknown` is not `safe`. No label has been
reviewed by a person.

## Known limits

Templated and combinatorial rather than natural; small programs; derived cases
are not independent of their parent; the label check is specific to these templates. See
[limitations](docs/limitations.md).

## Safety

Cases contain intentional weaknesses and call dangerous functions on purpose. They are text
fixtures: do not run them. They contain no credentials, payloads, personal data or real hosts.
A scan rejects secret-shaped values.

## Provenance and versioning

Every case records its generator, template and version, seed, unit, parent and transformations.
The manifest records the package, schema and template versions, the source revision, the
configuration and seed, the sha256 of each file, counts by label and verification state, and the
licenses present. The same configuration and seed give the same bytes.

## License

The synthetic cases, the generator and the documentation are licensed under the
[Apache License 2.0](LICENSE). Every case records `"license": "Apache-2.0"`, and the manifest
counts the licenses present. Third-party material, if any is ever used, keeps its own license and
is listed in the case's `provenance.sources`; none is used at 0.1.0. The license does not grant
rights to Lafke trademarks. Private holdout data is managed separately and is not part of any
public release.

The license does not restrict use. Separately, this project's governance rule is that evaluation
data is not mixed into training data; see [data governance](docs/data-governance.md).

## Maintenance

Maintained by the Lafke maintainers in the `lafke/corpus` repository. Report problems as described
in [SECURITY.md](SECURITY.md) or through an issue.
