"""The axes of the case space and the specification of one contrast pair."""

from __future__ import annotations

from dataclasses import dataclass

from corpus.hashing import sha256_hex

#: How the value travels between the input and the sink.
FLOWS = (
    "direct",
    "local-chain",
    "container",
    "class-field",
    "value-helper",
    "value-helper-module",
    "sink-helper",
    "sink-module",
)
#: The control flow around the sink.
CONTROLS = ("straight", "branch-truthy", "branch-length", "loop", "try-except")
#: Checks on the input before it is used. None of them decides the weakness.
PRELUDES = ("none", "nonempty-check", "length-limit", "strip")


@dataclass(frozen=True)
class Spec:
    """Everything that decides the code of a contrast pair, except names and the seed."""

    cwe: str
    framework: str
    channel: str
    flow: str
    control: str
    prelude: str
    variant: str
    safe_kind: str
    language: str = "python"

    @property
    def key(self) -> str:
        prefix = "" if self.language == "python" else self.language + "|"
        return prefix + "|".join(
            (
                self.cwe,
                self.framework,
                self.channel,
                self.flow,
                self.control,
                self.prelude,
                self.variant,
                self.safe_kind,
            )
        )

    @property
    def unit_id(self) -> str:
        return "u-" + sha256_hex("unit\0" + self.key)[:16]

    @property
    def pair_id(self) -> str:
        return "p-" + sha256_hex("pair\0" + self.key)[:16]

    @property
    def family(self) -> str:
        prefix = "" if self.language == "python" else self.language + "|"
        return prefix + f"{self.cwe}|{self.framework}"
