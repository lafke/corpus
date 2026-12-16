"""The rules and the files of their members.

A pair is a ``vulnerable`` and a ``safe`` configuration that differ in the setting, or the
combination of settings, that decides the condition. An ``unknown`` member leaves that setting to
a value that the files do not contain.
"""

from __future__ import annotations

from dataclasses import dataclass, field

Files = dict[str, str]


@dataclass(frozen=True)
class Pair:
    #: Names of the two members, such as the setting that each one has.
    vulnerable: str
    safe: str
    bad: Files
    good: Files
    #: Text of the line of the vulnerable member that shows the condition.
    evidence: str


@dataclass(frozen=True)
class Rule:
    name: str
    format: str
    cwe: str
    condition: str
    limits: str
    pairs: tuple[Pair, ...]
    unknown: dict[str, Files] = field(default_factory=dict)


def _text(*lines: str) -> str:
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------ Dockerfile

_BASE = "FROM registry.invalid/runtime:1.4"


def _docker(*lines: str) -> Files:
    return {"Dockerfile": _text(*lines)}


DOCKERFILE = (
    Rule(
        "dockerfile-root-user",
        "dockerfile",
        "CWE-250",
        "The process of the final stage runs as root.",
        "Assumes that the base image declares no user.",
        (
            Pair(
                "no-user",
                "service-user",
                _docker(_BASE, "COPY app /srv/app", 'CMD ["/srv/app"]'),
                _docker(_BASE, "COPY app /srv/app", "USER 10001", 'CMD ["/srv/app"]'),
                "CMD",
            ),
            Pair(
                "back-to-root",
                "stays-unprivileged",
                _docker(_BASE, "USER 10001", "COPY app /srv/app", "USER root", 'CMD ["/srv/app"]'),
                _docker(_BASE, "USER root", "COPY app /srv/app", "USER 10001", 'CMD ["/srv/app"]'),
                "USER root",
            ),
            Pair(
                "user-only-in-builder",
                "user-in-final-stage",
                _docker(
                    _BASE + " AS build",
                    "USER 10001",
                    "RUN make",
                    _BASE,
                    "COPY --from=build /out /srv",
                    'CMD ["/srv/app"]',
                ),
                _docker(
                    _BASE + " AS build",
                    "RUN make",
                    _BASE,
                    "COPY --from=build /out /srv",
                    "USER 10001",
                    'CMD ["/srv/app"]',
                ),
                "CMD",
            ),
        ),
        {"user-from-build-argument": _docker(_BASE, "ARG RUN_AS", "USER ${RUN_AS}")},
    ),
    Rule(
        "dockerfile-unverified-download",
        "dockerfile",
        "CWE-494",
        "The image adds a remote file without checking its digest.",
        "Only ADD is considered; a download by RUN is outside this rule.",
        (
            Pair(
                "no-checksum",
                "checksum",
                _docker(_BASE, "ADD https://downloads.invalid/tool.tar.gz /opt/", "USER 10001"),
                _docker(
                    _BASE,
                    "ADD --checksum=sha256:" + "0" * 64 + " https://downloads.invalid/tool.tar.gz "
                    "/opt/",
                    "USER 10001",
                ),
                "ADD",
            ),
        ),
        {
            "checksum-from-build-argument": _docker(
                _BASE,
                "ARG DIGEST",
                "ADD --checksum=${DIGEST} https://downloads.invalid/tool.tar.gz /opt/",
            )
        },
    ),
)

# --------------------------------------------------------------------------------- Compose


def _compose(*lines: str) -> Files:
    return {
        "compose.yaml": _text("services:", "  app:", "    image: registry.invalid/app:1.0", *lines)
    }


def _database(port: str, method: str) -> Files:
    return {
        "compose.yaml": _text(
            "services:",
            "  db:",
            "    image: registry.invalid/postgres:16",
            "    environment:",
            f"      POSTGRES_HOST_AUTH_METHOD: {method}",
            "    ports:",
            f'      - "{port}"',
        )
    }


COMPOSE = (
    Rule(
        "compose-host-control",
        "compose",
        "CWE-250",
        "A service gets control of the host: privileged mode or the container engine socket.",
        "Other capabilities and namespaces are not considered.",
        (
            Pair(
                "privileged",
                "unprivileged",
                _compose("    privileged: true"),
                _compose("    privileged: false"),
                "privileged",
            ),
            Pair(
                "engine-socket",
                "data-volume",
                _compose("    volumes:", "      - /var/run/docker.sock:/var/run/docker.sock"),
                _compose("    volumes:", "      - app-data:/var/lib/app"),
                "docker.sock",
            ),
        ),
        {"privileged-from-environment": _compose("    privileged: ${PRIVILEGED}")},
    ),
    Rule(
        "compose-open-database",
        "compose",
        "CWE-306",
        "A database that asks for no password is published on every host interface.",
        "Both settings are needed. A network rule outside the files is not considered.",
        (
            Pair(
                "published-trust",
                "published-password",
                _database("5432:5432", "trust"),
                _database("5432:5432", "scram-sha-256"),
                "POSTGRES_HOST_AUTH_METHOD",
            ),
            Pair(
                "all-interfaces-trust",
                "loopback-trust",
                _database("0.0.0.0:5432:5432", "trust"),
                _database("127.0.0.1:5432:5432", "trust"),
                "0.0.0.0",  # noqa: S104 - a fixture value
            ),
        ),
        {"bind-address-from-environment": _database("${BIND}:5432:5432", "trust")},
    ),
)

# ------------------------------------------------------------------------------ Kubernetes


def _deployment(pod: tuple[str, ...] = (), container: tuple[str, ...] = (), extra=()) -> Files:
    lines = [
        "apiVersion: apps/v1",
        "kind: Deployment",
        "metadata:",
        "  name: app",
        "spec:",
        "  selector:",
        "    matchLabels:",
        "      app: app",
        "  template:",
        "    metadata:",
        "      labels:",
        "        app: app",
        "    spec:",
    ]
    if pod:
        lines += ["      securityContext:", *("        " + x for x in pod)]
    lines += [
        "      containers:",
        "        - name: app",
        "          image: registry.invalid/app:1.0",
    ]
    if container:
        lines += ["          securityContext:", *("            " + x for x in container)]
    return {"deployment.yaml": _text(*lines, *extra)}


def _host_path(path: str) -> Files:
    return _deployment(
        container=("runAsUser: 10001",),
        extra=(
            "      volumes:",
            "        - name: data",
            "          hostPath:",
            f"            path: {path}",
        ),
    )


KUBERNETES = (
    Rule(
        "kubernetes-root-user",
        "kubernetes",
        "CWE-250",
        "A container runs with user id 0.",
        "Admission policies of a cluster are not considered.",
        (
            Pair(
                "container-overrides-pod",
                "pod-user-applies",
                _deployment(("runAsUser: 10001",), ("runAsUser: 0",)),
                _deployment(("runAsUser: 10001",), ("readOnlyRootFilesystem: true",)),
                "runAsUser: 0",
            ),
            Pair(
                "pod-user-root",
                "container-overrides-root",
                _deployment(("runAsUser: 0",)),
                _deployment(("runAsUser: 0",), ("runAsUser: 10001",)),
                "runAsUser: 0",
            ),
        ),
        {"user-of-the-image": _deployment()},
    ),
    Rule(
        "kubernetes-host-access",
        "kubernetes",
        "CWE-250",
        "A container is privileged or mounts the root directory of its node.",
        "Capabilities and other host paths are not considered.",
        (
            Pair(
                "privileged",
                "unprivileged",
                _deployment(container=("privileged: true",)),
                _deployment(container=("privileged: false",)),
                "privileged",
            ),
            Pair(
                "node-root",
                "application-directory",
                _host_path("/"),
                _host_path("/var/lib/app"),
                "path: /",
            ),
        ),
    ),
)

# ------------------------------------------------------------------------------- Terraform


def _ssh(cidr: str, ports: tuple[int, int] = (22, 22), *extra: str) -> Files:
    return {
        "main.tf": _text(
            *extra,
            'resource "aws_security_group" "app" {',
            "  ingress {",
            f"    from_port   = {ports[0]}",
            f"    to_port     = {ports[1]}",
            '    protocol    = "tcp"',
            f"    cidr_blocks = {cidr}",
            "  }",
            "}",
        )
    }


def _bucket(acl: str, blocked: str | None) -> Files:
    lines = [
        'resource "aws_s3_bucket" "reports" {',
        '  bucket = "example-reports"',
        "}",
        "",
        'resource "aws_s3_bucket_acl" "reports" {',
        "  bucket = aws_s3_bucket.reports.id",
        f'  acl    = "{acl}"',
        "}",
    ]
    if blocked is not None:
        lines += [
            "",
            'resource "aws_s3_bucket_public_access_block" "reports" {',
            "  bucket             = aws_s3_bucket.reports.id",
            f"  ignore_public_acls = {blocked}",
            "}",
        ]
    return {"main.tf": _text(*lines)}


TERRAFORM = (
    Rule(
        "terraform-open-ssh",
        "terraform",
        "CWE-284",
        "A security group admits SSH from every address.",
        "Only inline ingress rules of one security group are considered.",
        (
            Pair(
                "any-address",
                "private-range",
                _ssh('["0.0.0.0/0"]'),
                _ssh('["10.0.0.0/8"]'),
                "0.0.0.0/0",
            ),
            Pair(
                "every-port",
                "https-only",
                _ssh('["0.0.0.0/0"]', (0, 65535)),
                _ssh('["0.0.0.0/0"]', (443, 443)),
                "0.0.0.0/0",
            ),
        ),
        {
            "range-from-variable": _ssh(
                "[var.admin_range]",
                (22, 22),
                'variable "admin_range" {',
                "  type = string",
                "}",
                "",
            )
        },
    ),
    Rule(
        "terraform-public-bucket",
        "terraform",
        "CWE-732",
        "An object store is readable by everyone through its access list.",
        "Bucket policies and account-wide blocks are not considered.",
        (
            Pair(
                "public-acl",
                "private-acl",
                _bucket("public-read", None),
                _bucket("private", None),
                "public-read",
            ),
            Pair(
                "block-disabled",
                "public-acl-ignored",
                _bucket("public-read", "false"),
                _bucket("public-read", "true"),
                "public-read",
            ),
        ),
    ),
)

# -------------------------------------------------------------------------- GitHub Actions

_CHECKOUT = "      - uses: actions/checkout@" + "0" * 40 + " # v4"
_WORKFLOW = ".github/workflows/check.yml"


def _workflow(trigger: str, *steps: str) -> Files:
    return {
        _WORKFLOW: _text(
            "name: check",
            f"on: [{trigger}]",
            "permissions:",
            "  contents: read",
            "jobs:",
            "  check:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            *steps,
        )
    }


_HEAD = ("        with:", "          ref: ${{ github.event.pull_request.head.sha }}")

ACTIONS = (
    Rule(
        "actions-untrusted-checkout",
        "github-actions",
        "CWE-829",
        "A workflow with the trust of the base repository checks out and runs pull request code.",
        "Both the trigger and the checked out revision are needed.",
        (
            Pair(
                "target-with-head",
                "target-with-base",
                _workflow("pull_request_target", _CHECKOUT, *_HEAD, "      - run: make test"),
                _workflow("pull_request_target", _CHECKOUT, "      - run: make test"),
                "pull_request.head",
            ),
            Pair(
                "head-under-target",
                "head-under-pull-request",
                _workflow("pull_request_target, push", _CHECKOUT, *_HEAD, "      - run: make test"),
                _workflow("pull_request, push", _CHECKOUT, *_HEAD, "      - run: make test"),
                "pull_request.head",
            ),
        ),
    ),
    Rule(
        "actions-script-injection",
        "github-actions",
        "CWE-78",
        "Text that a stranger writes is expanded into the script of a step.",
        "Only the titles and bodies of issues and pull requests are considered.",
        (
            Pair(
                "expanded-title",
                "title-in-environment",
                _workflow("issues", '      - run: echo "${{ github.event.issue.title }}"'),
                _workflow(
                    "issues",
                    '      - run: echo "$TITLE"',
                    "        env:",
                    "          TITLE: ${{ github.event.issue.title }}",
                ),
                "run:",
            ),
            Pair(
                "expanded-body",
                "expanded-number",
                _workflow(
                    "pull_request", '      - run: echo "${{ github.event.pull_request.body }}"'
                ),
                _workflow(
                    "pull_request", '      - run: echo "${{ github.event.pull_request.number }}"'
                ),
                "run:",
            ),
        ),
    ),
)

RULES: tuple[Rule, ...] = (*DOCKERFILE, *COMPOSE, *KUBERNETES, *TERRAFORM, *ACTIONS)
