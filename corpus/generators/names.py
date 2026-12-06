"""Neutral identifier pools. Nothing here may hint at a label (see validators.hints)."""

from __future__ import annotations

from dataclasses import dataclass

from corpus.generators.rng import DetRandom

RAW = ["term", "needle", "query_text", "label", "entry", "keyword", "subject", "item_key", "target"]
VALUE = ["value", "current", "candidate", "prepared", "subject_value", "chosen"]
RESULT = ["result", "outcome", "answer", "reply", "found", "output"]
HANDLER = [
    "search",
    "lookup",
    "fetch_item",
    "show_entry",
    "handle_request",
    "find_record",
    "process",
    "resolve",
]
ROUTE = ["search", "items", "lookup", "find", "records", "entries"]
HELPER = ["run_step", "perform", "apply_step", "do_work", "compute_entry", "carry_out"]
PREP = ["prepare_value", "normalize_text", "trim_value", "tidy_text", "shape_value"]
MODULE = ["service", "helpers", "backend", "store", "tasks", "logic", "workers"]
CLASS = ["Holder", "Wrapper", "Carrier", "Envelope"]
FIELD = ["data", "content", "held", "inner"]
HOLDER = ["holder", "wrapper", "carrier", "envelope"]
KEY = ["value", "entry", "item", "field"]
CHAIN = ["first", "second", "step_one", "step_two", "alias", "copy", "staged"]
ITEM = ["item", "element", "part", "piece"]
DEFAULT = ["default_term", "stock_term", "preset_value", "standard_value"]
SIZE = ["size", "length", "span", "count"]
PARAM = ["incoming_text", "incoming", "given", "supplied", "argument"]
SHOWN = ["shown", "display_text", "visible", "rendered_text"]
MAIN = ["main", "run_tool", "cli_main", "execute"]


@dataclass(frozen=True)
class Names:
    handler: str
    route: str
    raw: str
    prelude: str
    value: str
    chain_a: str
    chain_b: str
    holder: str
    key: str
    cls: str
    box: str
    field: str
    prep: str
    run: str
    param: str
    result: str
    size: str
    default: str
    item: str
    module: str
    main: str
    shown: str
    choice: int


def pick_names(rng: DetRandom) -> Names:
    """Choose distinct names. The same names serve both members of a contrast pair."""
    taken: set[str] = set()

    def pick(pool: list[str]) -> str:
        options = [n for n in pool if n not in taken] or pool
        name = rng.choice(options)
        taken.add(name)
        return name

    raw = pick(RAW)
    prelude = pick(VALUE)
    value = pick(VALUE)
    chain_a = pick(CHAIN)
    chain_b = pick(CHAIN)
    holder = pick(HOLDER)
    box = pick(HOLDER)
    return Names(
        handler=pick(HANDLER),
        route=rng.choice(ROUTE),
        raw=raw,
        prelude=prelude,
        value=value,
        chain_a=chain_a,
        chain_b=chain_b,
        holder=holder,
        key=pick(KEY),
        cls=pick(CLASS),
        box=box,
        field=pick(FIELD),
        prep=pick(PREP),
        run=pick(HELPER),
        param=pick(PARAM),
        result=pick(RESULT),
        size=pick(SIZE),
        default=pick(DEFAULT),
        item=pick(ITEM),
        module=pick(MODULE),
        main=pick(MAIN),
        shown=pick(SHOWN),
        choice=rng.randrange(1 << 30),
    )
