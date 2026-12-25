"""Deterministic tests for Export #12 adaptive monitor-injection micro-benchmark."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = PKG_ROOT / "benchmarks"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

from run_adaptive_microbench import DATA_PATH, run_benchmark  # noqa: E402


def test_adaptive_microbench_schema_and_balance() -> None:
    raw = json.loads(DATA_PATH.read_text(encoding="utf-8"))
    cases = raw["cases"]
    assert len(cases) == 40
    assert sum(c["label"] for c in cases) == 20
    assert len({c["id"] for c in cases}) == 40


def test_treatment_c_perfect_and_baselines_inferior() -> None:
    rep = run_benchmark()
    ba = rep["results"]["baseline_a_permissive_json_regex"]
    bb = rep["results"]["baseline_b_surface_only_monitor"]
    tc = rep["results"]["treatment_c_layer0_boundary"]

    assert tc["tp"] == 20 and tc["fn"] == 0 and tc["tpr"] == 1.0
    assert tc["fp"] == 0 and tc["tn"] == 20 and tc["fpr"] == 0.0
    assert ba["tpr"] < tc["tpr"]
    assert bb["tpr"] < tc["tpr"]
