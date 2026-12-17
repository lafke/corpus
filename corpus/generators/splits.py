"""Assignment of cases to development, regression, evaluation and holdout.

A split is chosen per group, never per case, so a contrast pair and everything derived from it
stay together. The default group is the pair (one unit of generation). ``group_by="family"`` keeps
a whole weakness-and-framework family together, which makes evaluation measure a template family
that development never saw.

Holdout membership is decided with a secret key that is never stored: without the key nobody can
tell which groups are held out. A public corpus is not a held-out evaluation.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from corpus.generators.native import PROFILES
from corpus.generators.spec import Spec
from corpus.generators.templates import CATEGORIES
from corpus.hashing import sha256_hex

PUBLIC_SPLITS = ("development", "regression", "evaluation")
DEFAULT_RATIOS = {"development": 0.6, "regression": 0.2, "evaluation": 0.2}
#: What a group is: a unit, a family, or everything that shares one value of an axis. The axis
#: modes keep a whole framework, data flow, project layout or contrast technique in one split.
GROUP_MODES = ("unit", "family", "framework", "flow", "layout", "technique")


def holdout_key_id(key: bytes) -> str:
    """A short identifier of a holdout key, safe to record."""
    return hashlib.sha256(b"lafke-corpus-holdout-key-id\0" + key).hexdigest()[:12]


def _unit_interval(*parts: str) -> float:
    digest = hashlib.blake2b("\0".join(parts).encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big") / 2**64


@dataclass(frozen=True)
class SplitPolicy:
    ratios: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_RATIOS))
    group_by: str = "unit"
    salt: str = "lafke-corpus-split-v1"
    holdout_ratio: float = 0.0

    def __post_init__(self) -> None:
        if self.group_by not in GROUP_MODES:
            raise ValueError(f"group_by must be one of {', '.join(GROUP_MODES)}")
        if "holdout" in self.ratios:
            raise ValueError("holdout is set with holdout_ratio and a key, not in ratios")
        if set(self.ratios) - set(PUBLIC_SPLITS):
            raise ValueError(f"ratios may only name {', '.join(PUBLIC_SPLITS)}")
        if abs(sum(self.ratios.values()) - 1.0) > 1e-9:
            raise ValueError("ratios must sum to 1")
        if not 0 <= self.holdout_ratio < 1:
            raise ValueError("holdout_ratio must be in [0, 1)")

    def group_of(self, spec: Spec) -> str:
        return "g-" + sha256_hex(f"group\0{self.group_by}\0{spec.group_basis(self.group_by)}")[:16]

    def _public(self, spec: Spec) -> str:
        if self.group_by == "family":
            position = self._family_position(spec)
        else:
            position = _unit_interval(self.salt, self.group_by, spec.group_basis(self.group_by))
        total = 0.0
        for name in PUBLIC_SPLITS:
            total += self.ratios.get(name, 0.0)
            if position < total:
                return name
        return PUBLIC_SPLITS[-1]

    def _family_position(self, spec: Spec) -> float:
        """Spread the families of one weakness evenly over the splits."""
        if spec.generator != "classic":
            return _unit_interval(self.salt, "family", spec.split_family)
        category = CATEGORIES[spec.cwe]
        ranked = sorted(
            PROFILES[spec.language].frameworks(spec.cwe)
            if spec.language in PROFILES
            else category.frameworks,
            key=lambda fw: _unit_interval(self.salt, "family", spec.cwe, fw),
        )
        return (ranked.index(spec.framework) + 0.5) / len(ranked)

    def assign(self, spec: Spec, holdout_key: bytes | None = None) -> str:
        if self.holdout_ratio > 0:
            if holdout_key is None:
                raise ValueError("a holdout key is required when holdout_ratio is set")
            basis = self.group_of(spec).encode()
            draw = hmac.new(holdout_key, basis, hashlib.sha256).digest()
            if int.from_bytes(draw[:8], "big") / 2**64 < self.holdout_ratio:
                return "holdout"
        return self._public(spec)
