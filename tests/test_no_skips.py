"""SQUAWK_TEST_NO_SKIPS, the switch that makes a skipped test a failure. The real
`conftest.py` is loaded into a pytest of its own, over tests that skip in each way."""
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SKIPS = {
    "in the test": "import pytest\ndef test_a():\n    pytest.skip('no scanner')\n",
    "by a mark": "import pytest\n@pytest.mark.skipif(True, reason='no scanner')\n"
                 "def test_a(): pass\n",
    "in a fixture": "import pytest\n@pytest.fixture\ndef f(): pytest.skip('no scanner')\n"
                    "def test_a(f): pass\n",
    "as a whole file": "import pytest\npytest.skip('no scanner', allow_module_level=True)\n",
}


def run(tmp_path, text, **env):
    (tmp_path / "test_x.py").write_text(text)
    clean = {k: v for k, v in os.environ.items() if k != "SQUAWK_TEST_NO_SKIPS"}
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "conftest", "-p", "no:cacheprovider",
         "test_x.py"], cwd=tmp_path, capture_output=True, text=True, timeout=120,
        env={**clean, "PYTHONPATH": HERE, **env})


@pytest.mark.parametrize("how", sorted(SKIPS))
def test_a_skip_fails_with_the_switch_and_says_why(tmp_path, how):
    done = run(tmp_path, SKIPS[how], SQUAWK_TEST_NO_SKIPS="1")
    assert done.returncode in (1, 2), done.stdout
    assert "SQUAWK_TEST_NO_SKIPS allows none" in done.stdout and "no scanner" in done.stdout


@pytest.mark.parametrize("how", sorted(SKIPS))
def test_a_skip_is_a_skip_without_it(tmp_path, how):
    done = run(tmp_path, SKIPS[how])
    assert "1 skipped" in done.stdout and "failed" not in done.stdout, done.stdout


def test_a_pass_and_an_expected_failure_are_left_alone(tmp_path):
    done = run(tmp_path, "import pytest\ndef test_a(): pass\n"
               "@pytest.mark.xfail\ndef test_b(): assert 0\n", SQUAWK_TEST_NO_SKIPS="1")
    assert done.returncode == 0 and "1 passed, 1 xfailed" in done.stdout, done.stdout


def test_only_an_old_python_may_lack_tomllib(tmp_path):
    done = run(tmp_path, "import pytest\ndef test_a():\n"
               "    pytest.skip(\"could not import 'tomllib'\")\n", SQUAWK_TEST_NO_SKIPS="1")
    assert (done.returncode == 0) is (sys.version_info < (3, 11)), done.stdout
