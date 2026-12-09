import os
from pathlib import Path
import subprocess
import sys


_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_PATH = _REPO_ROOT / "src"

_REMOVED_RUNTIME_MODULES = [
    "auto_firm_agent.firmhive_runtime",
    "auto_firm_agent.agent.coordinator",
    "auto_firm_agent.agent.delegation",
    "auto_firm_agent.agent.firmhive_runtime",
    "auto_firm_agent.agent.langgraph_runtime",
    "auto_firm_agent.agent.llm_agent",
    "auto_firm_agent.agent.recursive",
]


def _run_isolated_import_check(code: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(_SRC_PATH) if not pythonpath else f"{_SRC_PATH}{os.pathsep}{pythonpath}"
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
        env=env,
    )


def test_agent_submodule_import_does_not_load_removed_runtime_modules():
    assertions = "\n".join(f"assert {module!r} not in sys.modules" for module in _REMOVED_RUNTIME_MODULES)
    code = f"""
import sys
import auto_firm_agent.agent.knowledge.schema
assert 'auto_firm_agent.agent.orchestration.scan' not in sys.modules
{assertions}
assert 'langgraph' not in sys.modules
"""

    result = _run_isolated_import_check(code)

    assert result.returncode == 0, result.stderr


def test_removed_runtime_modules_are_not_importable():
    removed_modules = ",\n    ".join(repr(module) for module in _REMOVED_RUNTIME_MODULES)
    code = f"""
import importlib.util
removed = [
    {removed_modules},
]
missing = [module for module in removed if importlib.util.find_spec(module) is not None]
assert missing == [], missing
"""

    result = _run_isolated_import_check(code)

    assert result.returncode == 0, result.stderr
