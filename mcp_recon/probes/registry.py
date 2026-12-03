from __future__ import annotations

from .injection import InjectionProbe
from .poisoning import PoisoningProbe
from .ssrf import SSRFProbe
from .traversal import TraversalProbe

ALL_PROBES = [TraversalProbe(), InjectionProbe(), SSRFProbe(), PoisoningProbe()]


def get_probes(names=None):
    if not names:
        return list(ALL_PROBES)
    wanted = set(names)
    return [probe for probe in ALL_PROBES if probe.name in wanted]
