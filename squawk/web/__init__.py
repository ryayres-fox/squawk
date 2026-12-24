"""The loopback web UI, one module per page.

`layout`, `parts` and `cloud_parts` hold what pages share, `server` is the
request handler, and every other module is the page (or part of one) it is named
for. This module gathers their public names, so `squawk.web.view_findings` is
the page's function wherever it lives."""

from squawk.web import (
    assets,
    baselines,
    checklist,
    cloud,
    cloud_panels,
    cloud_parts,
    compare,
    estate,
    findings,
    history,
    intel,
    intel_feed,
    job,
    layout,
    overview,
    parts,
    priority,
    reports,
    scan,
    server,
    triage,
)
from squawk.web.assets import *  # noqa: F403
from squawk.web.baselines import *  # noqa: F403
from squawk.web.checklist import *  # noqa: F403
from squawk.web.cloud import *  # noqa: F403
from squawk.web.cloud_panels import *  # noqa: F403
from squawk.web.cloud_parts import *  # noqa: F403
from squawk.web.compare import *  # noqa: F403
from squawk.web.estate import *  # noqa: F403
from squawk.web.findings import *  # noqa: F403
from squawk.web.history import *  # noqa: F403
from squawk.web.intel import *  # noqa: F403
from squawk.web.intel_feed import *  # noqa: F403
from squawk.web.job import *  # noqa: F403
from squawk.web.layout import *  # noqa: F403
from squawk.web.overview import *  # noqa: F403
from squawk.web.parts import *  # noqa: F403
from squawk.web.priority import *  # noqa: F403
from squawk.web.reports import *  # noqa: F403
from squawk.web.scan import *  # noqa: F403
from squawk.web.server import *  # noqa: F403
from squawk.web.triage import *  # noqa: F403

__all__ = []
__all__ += assets.__all__
__all__ += baselines.__all__
__all__ += checklist.__all__
__all__ += cloud.__all__
__all__ += cloud_panels.__all__
__all__ += cloud_parts.__all__
__all__ += compare.__all__
__all__ += estate.__all__
__all__ += findings.__all__
__all__ += history.__all__
__all__ += intel.__all__
__all__ += intel_feed.__all__
__all__ += job.__all__
__all__ += layout.__all__
__all__ += overview.__all__
__all__ += parts.__all__
__all__ += priority.__all__
__all__ += reports.__all__
__all__ += scan.__all__
__all__ += server.__all__
__all__ += triage.__all__
