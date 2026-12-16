"""Reads configuration files and decides what they say about each rule.

A reader parses the files and does not look at the catalog, so a label that the files do not
realize is found. It is a check of these fixtures, not an analysis tool: it covers only the
constructs that the rules name, and no label is taken from it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

import tree_sitter
import tree_sitter_hcl
import yaml

VULNERABLE, SAFE, UNKNOWN = "vulnerable", "safe", "unknown"
_VARIABLE = re.compile(r"\$\{?[A-Za-z_]\w*\}?")


class Unresolved:
    """A value that the files do not contain."""


UNRESOLVED = Unresolved()

_INSTRUCTIONS = frozenset(
    [
        "ADD",
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "ONBUILD",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    ]
)


def _instructions(text: str) -> list[tuple[str, str]]:
    found = []
    for raw in re.sub(r"\\\n", " ", text).split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        if word.upper() not in _INSTRUCTIONS or not rest:
            raise SyntaxError(f"not a Dockerfile instruction: {word}")
        found.append((word.upper(), rest.strip()))
    if not found or found[0][0] not in ("FROM", "ARG"):
        raise SyntaxError("a Dockerfile starts with FROM")
    return found


def _yaml(text: str) -> Any:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise SyntaxError(str(error)) from error


_HCL = tree_sitter.Language(tree_sitter_hcl.language())


def _hcl_value(node: tree_sitter.Node) -> Any:
    text = node.text.decode()
    if text.startswith("["):
        collection = node
        while collection.type != "tuple" and collection.named_child_count:
            collection = collection.named_children[0]
        return [_hcl_value(c) for c in collection.named_children if c.type == "expression"]
    if re.fullmatch(r'"[^"$]*"', text):
        return text[1:-1]
    if re.fullmatch(r"\d+", text):
        return int(text)
    if text in ("true", "false"):
        return text == "true"
    return UNRESOLVED


def _hcl_body(body: tree_sitter.Node | None) -> tuple[dict[str, Any], list]:
    attributes: dict[str, Any] = {}
    blocks = []
    for child in body.named_children if body else ():
        if child.type == "attribute":
            name, value = child.named_children[0], child.named_children[-1]
            attributes[name.text.decode()] = _hcl_value(value)
        elif child.type == "block":
            kind = child.named_children[0].text.decode()
            labels = [
                c.text.decode().strip('"') for c in child.named_children if c.type == "string_lit"
            ]
            inner = next((c for c in child.named_children if c.type == "body"), None)
            blocks.append((kind, labels, *_hcl_body(inner)))
    return attributes, blocks


def _hcl(text: str) -> list:
    tree = tree_sitter.Parser(_HCL).parse(text.encode())
    if tree.root_node.has_error:
        raise SyntaxError("the Terraform file does not parse")
    body = next((c for c in tree.root_node.named_children if c.type == "body"), None)
    return _hcl_body(body)[1]


PARSERS: dict[str, Callable[[str], Any]] = {
    "dockerfile": _instructions,
    "compose": _yaml,
    "kubernetes": _yaml,
    "terraform": _hcl,
    "github-actions": _yaml,
}


# ------------------------------------------------------------------------------ Dockerfile


def _final_stage(instructions) -> list[tuple[str, str]]:
    start = max(i for i, (word, _) in enumerate(instructions) if word == "FROM")
    return instructions[start:]


def _root_user(document) -> str:
    users = [rest for word, rest in _final_stage(document) if word == "USER"]
    if not users:
        return VULNERABLE
    if _VARIABLE.search(users[-1]):
        return UNKNOWN
    return VULNERABLE if users[-1].split(":")[0] in ("root", "0") else SAFE


def _unverified_download(document) -> str:
    for word, rest in _final_stage(document):
        if word == "ADD" and re.search(r"https?://", rest):
            checksum = re.search(r"--checksum=(\S+)", rest)
            if not checksum:
                return VULNERABLE
            if _VARIABLE.search(checksum.group(1)):
                return UNKNOWN
    return SAFE


# --------------------------------------------------------------------------------- Compose


def _services(document) -> list[Mapping[str, Any]]:
    return list(document["services"].values())


def _host_control(document) -> str:
    result = SAFE
    for service in _services(document):
        privileged = service.get("privileged", False)
        if any("docker.sock" in str(v) for v in service.get("volumes", ())):
            return VULNERABLE
        if privileged is True:
            return VULNERABLE
        if isinstance(privileged, str) and _VARIABLE.search(privileged):
            result = UNKNOWN
    return result


def _open_database(document) -> str:
    result = SAFE
    for service in _services(document):
        if service.get("environment", {}).get("POSTGRES_HOST_AUTH_METHOD") != "trust":
            continue
        for port in map(str, service.get("ports", ())):
            parts = port.rsplit(":", 2)
            address = parts[0] if len(parts) == 3 else "0.0.0.0"  # noqa: S104 - a fixture value
            if _VARIABLE.search(address):
                result = UNKNOWN
            elif address != "127.0.0.1":
                return VULNERABLE
    return result


# ------------------------------------------------------------------------------ Kubernetes


def _pod(document) -> Mapping[str, Any]:
    return document["spec"]["template"]["spec"]


def _kubernetes_user(document) -> str:
    pod = _pod(document)
    result = SAFE
    for container in pod["containers"]:
        context = {**pod.get("securityContext", {}), **container.get("securityContext", {})}
        user = context.get("runAsUser")
        if user == 0:
            return VULNERABLE
        if user is None and context.get("runAsNonRoot") is not True:
            result = UNKNOWN
    return result


def _host_access(document) -> str:
    pod = _pod(document)
    if any(v.get("hostPath", {}).get("path") == "/" for v in pod.get("volumes", ())):
        return VULNERABLE
    privileged = any(
        c.get("securityContext", {}).get("privileged") is True for c in pod["containers"]
    )
    return VULNERABLE if privileged else SAFE


# ------------------------------------------------------------------------------- Terraform


def _open_ssh(document) -> str:
    result = SAFE
    for kind, labels, _, blocks in document:
        if kind != "resource" or labels[0] != "aws_security_group":
            continue
        for name, _, rule, _ in blocks:
            if name != "ingress" or not rule["from_port"] <= 22 <= rule["to_port"]:
                continue
            ranges = rule["cidr_blocks"]
            if "0.0.0.0/0" in ranges:
                return VULNERABLE
            if UNRESOLVED in ranges:
                result = UNKNOWN
    return result


def _public_bucket(document) -> str:
    resources = {labels[0]: attributes for kind, labels, attributes, _ in document if labels}
    public = resources.get("aws_s3_bucket_acl", {}).get("acl", "private").startswith("public-")
    ignored = resources.get("aws_s3_bucket_public_access_block", {}).get("ignore_public_acls")
    return VULNERABLE if public and ignored is not True else SAFE


# -------------------------------------------------------------------------- GitHub Actions


def _steps(document) -> list[Mapping[str, Any]]:
    return [step for job in document["jobs"].values() for step in job["steps"]]


def _triggers(document) -> list[str]:
    # YAML 1.1 reads the key ``on`` as true.
    on = document.get("on", document.get(True, []))
    return [on] if isinstance(on, str) else list(on)


def _untrusted_checkout(document) -> str:
    head = any(
        "pull_request.head" in str(step.get("with", {}).get("ref", ""))
        for step in _steps(document)
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    return VULNERABLE if head and "pull_request_target" in _triggers(document) else SAFE


_STRANGER = re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request)\.(title|body)\s*\}\}")


def _script_injection(document) -> str:
    injected = any(_STRANGER.search(str(step.get("run", ""))) for step in _steps(document))
    return VULNERABLE if injected else SAFE


READERS: dict[str, Callable[[Any], str]] = {
    "dockerfile-root-user": _root_user,
    "dockerfile-unverified-download": _unverified_download,
    "compose-host-control": _host_control,
    "compose-open-database": _open_database,
    "kubernetes-root-user": _kubernetes_user,
    "kubernetes-host-access": _host_access,
    "terraform-open-ssh": _open_ssh,
    "terraform-public-bucket": _public_bucket,
    "actions-untrusted-checkout": _untrusted_checkout,
    "actions-script-injection": _script_injection,
}


def judge(rule: str, format_name: str, files: list[Mapping[str, str]]) -> str:
    """What the files say about ``rule``. Raises ``SyntaxError`` when they do not parse."""
    return READERS[rule](PARSERS[format_name](files[0]["content"]))
