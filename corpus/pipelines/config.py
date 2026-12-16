"""The configuration of a run and the hash that decides whether a resume may continue."""

from __future__ import annotations

import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from corpus import __version__
from corpus.generators.native import PROFILES
from corpus.generators.scenario import DIALECTS, SCENARIO_VERSION
from corpus.generators.scenario.space import Choice
from corpus.generators.scenario.transforms import RULES as SCENARIO_RULES
from corpus.generators.space import CaseSpace, InvalidCombination
from corpus.generators.splits import DEFAULT_RATIOS, SplitPolicy
from corpus.generators.templates import TEMPLATE_VERSION
from corpus.generators.transforms.rules import RULES
from corpus.generators.unit import GENERATOR, LANGUAGE_VERSION, Settings
from corpus.hashing import canonical_json, sha256_hex
from corpus.schema.case import DEFAULT_LICENSE, SCHEMA_VERSION

SUITES = Path(__file__).resolve().parent.parent / "suites"


GENERATORS = ("classic", "scenario")
#: Axes that only the scenario generator can restrict.
AXIS_FILTERS = ("channels", "flows", "controls", "techniques", "layouts")


class ConfigError(ValueError):
    """The configuration is invalid."""


@dataclass(frozen=True)
class RunConfig:
    """Everything that decides the content of a corpus. Output must not depend on anything else."""

    language: str = "python"
    cwes: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    seed: int = 0
    #: How many units to generate. A unit is a contrast pair, maybe an undetermined case, and the
    #: cases derived from them.
    limit: int = 160
    derive: int = 2
    unknown_every: int = 6
    license: str = DEFAULT_LICENSE
    ratios: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_RATIOS))
    group_by: str = "unit"
    holdout_ratio: float = 0.0
    shard_units: int = 20
    #: ``scenario`` is implied for a language that only it can write.
    generator: str = "classic"
    channels: tuple[str, ...] = ()
    flows: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    layouts: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.generator not in GENERATORS:
            raise ConfigError(f"generator must be one of {', '.join(GENERATORS)}")
        if self.language not in ("python", *PROFILES) and self.language in DIALECTS:
            object.__setattr__(self, "generator", "scenario")
        if self.generator == "classic" and any(getattr(self, a) for a in AXIS_FILTERS):
            raise ConfigError(f"{', '.join(AXIS_FILTERS)} need the scenario generator")
        if self.limit < 1:
            raise ConfigError("limit must be at least 1")
        if self.shard_units < 1:
            raise ConfigError("shard_units must be at least 1")
        if self.derive < 0 or self.unknown_every < 1:
            raise ConfigError("derive must be >= 0 and unknown_every >= 1")
        try:
            self.policy()
            self.space()
        except (ValueError, InvalidCombination) as error:
            raise ConfigError(str(error)) from error
        if self.limit > self.space().size:
            raise ConfigError(f"limit {self.limit} exceeds the {self.space().size} pairs available")

    def policy(self) -> SplitPolicy:
        return SplitPolicy(
            ratios=dict(self.ratios), group_by=self.group_by, holdout_ratio=self.holdout_ratio
        )

    def space(self) -> CaseSpace:
        choice = None
        if self.generator == "scenario":
            choice = Choice(**{axis: getattr(self, axis) for axis in AXIS_FILTERS})
        return CaseSpace(self.cwes or None, self.frameworks or None, self.language, choice)

    def settings(self) -> Settings:
        return Settings(
            seed=self.seed,
            derive=self.derive,
            license=self.license,
            split_policy=self.policy(),
            unknown_every=self.unknown_every,
        )

    @property
    def shards(self) -> int:
        return -(-self.limit // self.shard_units)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["cwes"] = list(self.cwes)
        data["frameworks"] = list(self.frameworks)
        # Left out at their defaults, so that the hash of an existing configuration stands.
        if self.generator == "classic":
            del data["generator"]
        for axis in AXIS_FILTERS:
            if data[axis]:
                data[axis] = list(data[axis])
            else:
                del data[axis]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunConfig:
        known = set(cls.__dataclass_fields__)
        unknown = set(data) - known
        if unknown:
            raise ConfigError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
        values = dict(data)
        for key in ("cwes", "frameworks", *AXIS_FILTERS):
            if key in values:
                values[key] = tuple(values[key])
        return cls(**values)

    def with_overrides(self, **overrides: Any) -> RunConfig:
        data = self.to_dict()
        data.update({k: v for k, v in overrides.items() if v is not None})
        return RunConfig.from_dict(data)


def versions(language: str = "python", generator: str = "classic") -> dict[str, Any]:
    """The versions that, with the configuration, decide the output."""
    if generator == "scenario":
        return {
            "corpus": __version__,
            "schema": SCHEMA_VERSION,
            "generator": GENERATOR,
            "templates": TEMPLATE_VERSION,
            "scenario": SCENARIO_VERSION,
            "rules": dict.fromkeys(SCENARIO_RULES, 1),
            "language_version": DIALECTS[language].version,
        }
    profile = PROFILES.get(language)
    return {
        "corpus": __version__,
        "schema": SCHEMA_VERSION,
        "generator": GENERATOR,
        "templates": TEMPLATE_VERSION,
        "rules": dict.fromkeys(profile.transforms, 1)
        if profile
        else {name: rule.version for name, rule in sorted(RULES.items())},
        "language_version": profile.version if profile else LANGUAGE_VERSION,
    }


def config_hash(config: RunConfig, holdout_key_id: str | None) -> str:
    """Identifies a run: a resume continues only a run with the same hash."""
    payload = {
        "config": config.to_dict(),
        "versions": versions(config.language, config.generator),
        "holdout_key": holdout_key_id,
    }
    return sha256_hex(canonical_json(payload))


def load_suite(name_or_path: str) -> RunConfig:
    """A configuration from a TOML file, or from a built-in suite name such as ``default``."""
    path = Path(name_or_path)
    if not path.suffix:
        path = SUITES / f"{name_or_path}.toml"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"cannot read suite {name_or_path}: {error.strerror}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path} is not valid TOML: {error}") from error
    data.pop("name", None)
    data.pop("description", None)
    ratios = data.pop("ratios", None)
    if ratios is not None:
        data["ratios"] = ratios
    return RunConfig.from_dict(data)
