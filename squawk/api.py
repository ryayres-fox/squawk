"""What code outside the package may rely on.

Squawk's interface is its command line and the evidence it writes. This
module is the small Python surface beside them: the names code outside the
package uses today, which are the entry point (`squawk.py`) and the lab
checks in `dev/`. A structure test fails when such code uses a public
package name that is not listed here, so adding to this list is a decision
made in review, not a side effect of an import.

Everything else in `squawk` is internal and can change in any release. The
tests are not outside code: they reach what they test either way, through the
package (`squawk.SERVICES`) or the module that defines it (`from squawk.stages
import _oidc_grant`), and a private name always the second way. No two modules
export one name (a structure test holds that), so `squawk.X` is never a choice
between two definitions.
"""

from squawk.checklist import grep_sweep
from squawk.cli import main
from squawk.core import ABORT_SWEEP_AGE, __version__

# The decisions ledger (the checklist's is `checklist_ledger_path`).
from squawk.decisions import ledger_path, record_decision, verify_ledger
from squawk.evidence import hash_run_files, list_runs, load_findings, remediation_timeline

__all__ = [
    'ABORT_SWEEP_AGE',
    '__version__',
    'grep_sweep',
    'hash_run_files',
    'ledger_path',
    'list_runs',
    'load_findings',
    'main',
    'record_decision',
    'remediation_timeline',
    'verify_ledger',
]
