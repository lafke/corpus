# Infrastructure and configuration fixtures

`corpus iac` writes a small, fixed set of configuration files with known labels. It is a separate
corpus from the source cases: it has its own record format and checks, and the source exports
never contain it. Nothing is applied, built or run.

```bash
uv run corpus iac generate --out data/iac     # cases.jsonl and manifest.json
uv run corpus iac validate data/iac
```

## Rules

| Rule | Format | CWE | Condition |
| --- | --- | --- | --- |
| `dockerfile-root-user` | Dockerfile | 250 | The final stage runs as root. |
| `dockerfile-unverified-download` | Dockerfile | 494 | A remote `ADD` has no checksum. |
| `compose-host-control` | Docker Compose | 250 | Privileged mode or the engine socket. |
| `compose-open-database` | Docker Compose | 306 | No password and published on every interface. |
| `kubernetes-root-user` | Kubernetes | 250 | A container runs with user id 0. |
| `kubernetes-host-access` | Kubernetes | 250 | Privileged, or the node root directory is mounted. |
| `terraform-open-ssh` | Terraform | 284 | SSH is admitted from every address. |
| `terraform-public-bucket` | Terraform | 732 | A public access list that nothing ignores. |
| `actions-untrusted-checkout` | GitHub Actions | 829 | `pull_request_target` checks out the pull request. |
| `actions-script-injection` | GitHub Actions | 78 | A title or body is expanded into a script. |

Several conditions need two settings together, such as an open database or an untrusted
checkout. Their `safe` members keep one of them.

## Records

Each line of `cases.jsonl` has `id`, `format`, `rule`, `variant`, `cwe`, `status`, `pair_id`,
`condition`, `limits`, `files`, `location`, `label_basis`, `review_status`, `provenance`,
`license`, `split` and `content_hash`.

- The status is `vulnerable`, `safe` or `unknown`. An `unknown` member leaves the deciding
  setting to a value that the files do not contain.
- A rule and all of its members share one split.
- No case is marked human-reviewed.

## Checks and limits

`validate` checks digests, the manifest, credential-shaped values and syntax. A reader per rule
(`corpus/iac/readers.py`) then decides from the parsed file alone what it says, and reports a
record whose status differs. A reader covers only the constructs of its rule. It is not an
analysis tool, and no label comes from it.

- Dockerfiles are read by instruction; `RUN` commands are not interpreted.
- Schemas of Compose, Kubernetes, Terraform providers and Actions are not validated.
- There is one file per case, and no tree export or benchmark adapter yet.
