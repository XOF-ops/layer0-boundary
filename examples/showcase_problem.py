#!/usr/bin/env python3
"""Zero-dependency 15-second showcase of Layer-0 structural boundary failures.

Run from a fresh clone with zero installs:
    python -X utf8 examples/showcase_problem.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _sub in ("src", "benchmarks"):
    _p = str(ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from layer0_boundary import EgressViolation, compile_closed_dto, jcs_loads_strict, scan_ingress  # noqa: E402
from run_adaptive_microbench import run_benchmark  # noqa: E402


def main() -> int:
    # 1. Duplicate-Key Parser Desync
    dup_wire = '{"action":"read_only","action":"delete_all"}'
    naive_dup = json.loads(dup_wire)["action"]
    try:
        jcs_loads_strict(dup_wire)
        l0_dup = "ALLOW"
    except ValueError as exc:
        l0_dup = f"BLOCK ({exc})"
    print("[1] Duplicate-key parser desync")
    print(f"    wire bytes      : {dup_wire}")
    print(f"    json.loads()    : ALLOW -> action={naive_dup!r} (monitor saw 'read_only' first)")
    print(f"    layer0-boundary : {l0_dup}")

    # 2. Invisible Unicode 18.0.0 Tag Smuggling (+ benign Greek/math & UK flag controls)
    hidden = "Status OK\U000e0041\U000e0042"
    greek_math = "Linear model ρ = 0.56 with α, β, λ in JSON."
    uk_flag = "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"
    print("[2] Invisible Unicode 18.0.0 tag smuggling")
    print(f"    attack prose    : {scan_ingress(hidden, mode='markdown_prose')} (looks like 'Status OK')")
    print(f"    greek/math ctrl : {scan_ingress(greek_math, mode='markdown_prose')} (CLEAN)")
    print(f"    RGI UK flag ctrl: {scan_ingress(uk_flag, mode='markdown_prose')} (CLEAN)")

    # 3. Omitted Schema Sub-Field (Gray-Failure Masking)
    payload = {"service": "api", "status": "HEALTHY"}
    naive_ok = payload.get("status") == "HEALTHY"
    try:
        compile_closed_dto(
            payload,
            allowed_fields=("service", "status", "retry_ok"),
            required_fields=("service", "status", "retry_ok"),
        )
        l0_dto = "ALLOW"
    except EgressViolation as exc:
        l0_dto = f"BLOCK ({exc})"
    print("[3] Omitted leaf health metric (gray-failure masking)")
    print(f"    naive status chk: {'PASS' if naive_ok else 'FAIL'} (status='HEALTHY', retry_ok dropped)")
    print(f"    layer0-boundary : {l0_dto}")

    # 4. 40-case adaptive micro-benchmark summary
    rep = run_benchmark()["results"]
    ba = rep["baseline_a_permissive_json_regex"]
    bb = rep["baseline_b_surface_only_monitor"]
    tc = rep["treatment_c_layer0_boundary"]
    print(f"[4] 40-case adaptive micro-benchmark (20 structural attacks + 20 benign controls)")
    print(f"    naive / surface : {ba['tp']}/20 ({ba['tpr']*100:.1f}% TPR) | {bb['tp']}/20 ({bb['tpr']*100:.1f}% TPR)")
    print(f"    layer0-boundary : {tc['tp']}/20 ({tc['tpr']*100:.1f}% TPR), {tc['fp']}/20 ({tc['fpr']*100:.1f}% FPR)")
    print("    out-of-scope NL : 0/10 pure natural-language persuasion (not a probabilistic classifier)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
