# Security Policy

## What this repository contains

Lafke corpus holds a generator and the fixtures it writes. The fixtures are small synthetic
programs that contain intentional weaknesses so that analysis tools can be evaluated. They are
text only. The tools in this repository never execute, import or install them, and you should
not either.

Do not run the code in a generated case. Some cases call functions such as `eval`,
`pickle.loads` or `os.system` on purpose.

## Reporting a vulnerability

Report problems in the generator, the validators or the CLI privately through GitHub Security
Advisories on [lafke/corpus](https://github.com/lafke/corpus/security/advisories/new). Examples:
a path that escapes the output directory, a symbolic link that is followed, or a secret that
reaches a log.

Do not open a public issue for an unreleased vulnerability. Intentional weaknesses in generated
fixtures are not vulnerabilities in this project.

We aim to acknowledge reports within 5 business days. Only the latest tagged release is
supported until v1.0. See also the
[organization policy](https://github.com/lafke/.github/blob/main/SECURITY.md).

## Handling of data

- The generator reads no network resource and sends no data to external services.
- It stores no credentials. A scan rejects suspected secrets in generated code.
- Holdout keys are supplied by file at run time and are never written to the output.
