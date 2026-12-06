"""CWE-502: deserialization of input."""

from __future__ import annotations

from corpus.generators.templates.base import Category, Ctx, Mitigation, Sink, Variant

#: Base64 of ``pickle.dumps({"a": 1})``; a harmless constant for the contrast case.
PICKLED = '"gASVCgAAAAAAAAB9lIwBYZRLAXMu"'


def _pickle_b64(c: Ctx) -> Sink:
    c.imp("base64")
    c.imp("pickle")
    c.add(f"{c.names.result} = pickle.loads(base64.b64decode({c.val}))", tag="sink")
    return Sink("loads", (0,))


def _pickle_bytes(c: Ctx) -> Sink:
    c.imp("pickle")
    c.add(f'{c.names.result} = pickle.loads({c.val}.encode("latin-1"))', tag="sink")
    return Sink("loads", (0,))


def _unpickler(c: Ctx) -> Sink:
    c.imp("base64")
    c.imp("io")
    c.imp("pickle")
    c.add(
        f"{c.names.result} = pickle.Unpickler(io.BytesIO(base64.b64decode({c.val}))).load()",
        tag="sink",
    )
    return Sink("load", ("receiver",))


def _yaml_full(c: Ctx) -> Sink:
    c.imp("yaml")
    c.add(f"{c.names.result} = yaml.load({c.val}, Loader=yaml.Loader)", tag="sink")
    return Sink("load", (0,))


def _json_parse(c: Ctx) -> Sink:
    c.imp("json")
    c.add(f"{c.names.result} = json.loads({c.val})", tag="sink")
    return Sink("loads", ())


def _yaml_safe(c: Ctx) -> Sink:
    c.imp("yaml")
    c.add(f"{c.names.result} = yaml.safe_load({c.val})", tag="sink")
    return Sink("safe_load", ())


JSON = {"json-parse": Mitigation(_json_parse, ("call:json.loads",))}

CATEGORY = Category(
    cwe="CWE-502",
    name="insecure-deserialization",
    frameworks=("flask", "django", "fastapi", "none"),
    subject="a deserialization call",
    variants=(
        Variant("pickle-base64", _pickle_b64, JSON, constant=PICKLED),
        Variant(
            "yaml-full",
            _yaml_full,
            {"yaml-safe": Mitigation(_yaml_safe, ("call:yaml.safe_load",))},
            constant='"a: 1"',
        ),
        Variant("pickle-bytes", _pickle_bytes, JSON, constant=PICKLED),
        Variant("pickle-unpickler", _unpickler, JSON, constant=PICKLED),
    ),
    constant=PICKLED,
)
