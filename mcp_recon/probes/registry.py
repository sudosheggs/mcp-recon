from __future__ import annotations

from .approval import ApprovalProbe
from .authz import AuthzProbe
from .injection import InjectionProbe
from .poisoning import PoisoningProbe
from .rugpull import RugPullProbe
from .ssrf import SSRFProbe
from .token import TokenPassthroughProbe
from .traversal import TraversalProbe

ALL_PROBES = [
    TraversalProbe(),
    InjectionProbe(),
    SSRFProbe(),
    PoisoningProbe(),
    ApprovalProbe(),
    AuthzProbe(),
    RugPullProbe(),
    TokenPassthroughProbe(),
]


def get_probes(names=None):
    if not names:
        return list(ALL_PROBES)
    wanted = set(names)
    return [probe for probe in ALL_PROBES if probe.name in wanted]
