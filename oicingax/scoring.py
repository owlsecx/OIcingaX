from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .bundle import Bundle
from .colour_design_system import C
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .icinga2 import audit_icinga2
from .icingaweb2 import audit_icingaweb2
from .nagios_core import audit_nagios
from .nrpe import audit_nrpe
from .nsclient import audit_nsclient
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT DRIVER
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_AUDITORS: Dict[str, Any] = {
    "icinga2": audit_icinga2, "icingaweb2": audit_icingaweb2, "nagios": audit_nagios,
    "nrpe": audit_nrpe, "nsclient": audit_nsclient,
}

def audit_target(product: str, path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    if product == "nagios" and path.name == "cgi.cfg":
        path = path.parent
    b = Bundle(product, path, ctx)
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    try:
        res, summary = _AUDITORS[product](b)
        ff.extend(res)
    except Exception as e:  # never let one target kill the run
        ff.append(finding("OIX-121", file=b.display, evidence=type(e).__name__ + ": " + str(e)))
    for disp, e in b.read_errors:
        ff.append(finding("OIX-122", file=disp, evidence=e))
    role = summary.get("role", PRODUCTS.get(product, product))
    ff.append(finding("OIX-120", file=b.display, evidence=role + ", " + str(len(b.files)) + " file(s) parsed"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": b.display, "path": str(path), "kind": product, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for product in PRODUCTS:
        for p in targets.get(product, []):
            reports.append(audit_target(product, p, ctx))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OIcingaX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}
def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
