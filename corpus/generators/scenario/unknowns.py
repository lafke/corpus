"""Why a case is ``unknown``: what the case does not contain that would decide its label.

An unknown case is a vulnerable member with one part left out. The part is named in
``features.unknown_reason``, so that a case is never unknown for an unstated reason and a tool is
never scored on something nobody can read from the files.
"""

from __future__ import annotations

from corpus.generators.scenario.model import Sink

PROVIDER = "unresolved-provider"
HELPER = "unresolved-helper"
CONFIG = "missing-configuration"
AUTHORIZATION = "runtime-authorization"

#: The reason, and what the case leaves out.
REASONS = {
    PROVIDER: "the value comes from a provider that the case does not contain",
    HELPER: (
        "the value passes a function that the case does not contain, which may or may not "
        "neutralize it"
    ),
    CONFIG: "whether the operation runs depends on a setting that the case does not contain",
    AUTHORIZATION: "whether the operation is allowed depends on a decision outside the case",
}

#: Reasons that put the opaque call in front of the operation instead of in the value's path.
GATES = (CONFIG, AUTHORIZATION)


def reasons_of(sink: Sink) -> tuple[str, ...]:
    """The reasons an operation can be unknown for.

    An operation that the input decides is unknown when the value, its path or the operation's
    reachability is outside the case. An access check has no value to hide: the decision itself
    is outside the case. Other operations are decided by the code alone, so none applies.
    """
    if sink.taint:
        return (PROVIDER, HELPER, CONFIG)
    if sink.access:
        return (AUTHORIZATION,)
    return ()
