"""Deterministic 2/2 test for examples/showcase_problem.py."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent
SHOWCASE = PKG_ROOT / "examples" / "showcase_problem.py"


def test_showcase_problem_deterministic_2of2() -> None:
    r1 = subprocess.run([sys.executable, "-X", "utf8", str(SHOWCASE)], capture_output=True, text=True, encoding="utf-8", check=True)
    r2 = subprocess.run([sys.executable, "-X", "utf8", str(SHOWCASE)], capture_output=True, text=True, encoding="utf-8", check=True)
    h1 = hashlib.sha256(r1.stdout.encode("utf-8")).hexdigest()
    h2 = hashlib.sha256(r2.stdout.encode("utf-8")).hexdigest()
    assert h1 == h2, f"Non-deterministic stdout: {h1} != {h2}"
    out = r1.stdout
    for needle in (
        "Duplicate JSON key",
        "unicode_tag_smuggling",
        "missing_required_field:retry_ok",
        "20/20",
        "0/20",
        "0/10",
    ):
        assert needle in out, f"Missing {needle!r} in showcase output"
