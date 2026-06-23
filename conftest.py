"""
Root conftest for Aegis-PromptGuard.

This belongs to pytest's *rootdir* and runs before test collection. Its job is
to make the engine package importable regardless of how pytest is invoked
(from the repo root, from an IDE, or in CI) — so tests can simply
`from engine.analyzer import ThreatAnalyzer` with no PYTHONPATH prefix.

The `pythonpath` setting in pytest.ini already covers pytest >= 7. This file is
a belt-and-suspenders fallback that also works for older pytest versions and
for tools that import the tests outside of a pytest run.
"""

import sys
from pathlib import Path

# Absolute path to the engine package directory (repo-root/python-engine).
_ENGINE_DIR = (Path(__file__).parent / "python-engine").resolve()

# Prepend so the local engine wins over any similarly named site package.
if _ENGINE_DIR.is_dir() and str(_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ENGINE_DIR))
