from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .audit_helpers import _safe_run
from .bundle import Bundle
from .knowledge_base import mask_secret, password_issue, tb
from .nrpe import check_command_line
from .parsers import parse_ini
from .perm_checks import check_perms

# ═══════════════════════════════════════════════════════════════
# NSCLIENT++ (nsclient.ini)
# ═══════════════════════════════════════════════════════════════


def audit_nsclient(b: Bundle) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ctx = b.ctx
    b.dirs.append(b.base.parent)
    ini = parse_ini(b.add(b.base) or "")
    fl = b.display
    ff: List[Dict[str, Any]] = []

    def every(key: str) -> List[Tuple[str, str, int]]:
        return [(s, kv[key][0], kv[key][1]) for s, kv in ini.items() if key in kv]

    ah = every("allowed hosts")
    if not ah:
        ff.append(b.f("OIX-100", "allowed hosts unset", fl))
    for sec, v, ln in ah:
        hs = [h.strip() for h in v.split(",") if h.strip()]
        if not hs or any(h in ("*", "0.0.0.0/0", "0.0.0.0", "::/0", "any") for h in hs):
            ff.append(b.f("OIX-100", "[" + sec + "] allowed hosts = " + (v or "''"), fl, ln))
    for sec, v, ln in every("password"):
        iss = password_issue(v)
        if iss:
            ff.append(b.f("OIX-101", "[" + sec + "] password: " + iss + " (" + mask_secret(v) + ")", fl, ln))
        else:
            ff.append(b.f("OIX-102", "[" + sec + "] password = " + mask_secret(v), fl, ln))
    args = [x for x in every("allow arguments") if tb(x[1])]
    nasty = [x for x in every("allow nasty characters") if tb(x[1])]
    for sec, v, ln in args:
        ff.append(b.f("OIX-103", "[" + sec + "] allow arguments = " + v, fl, ln))
    for sec, v, ln in nasty:
        ff.append(b.f("OIX-104", "[" + sec + "] allow nasty characters = " + v, fl, ln))
    if not args and not nasty:
        ff.append(b.f("OIX-129", "allow arguments / nasty characters off", fl))
    for sec, v, ln in every("insecure"):
        if tb(v):
            ff.append(b.f("OIX-105", "[" + sec + "] insecure = " + v, fl, ln))
    for sec, v, ln in every("use ssl"):
        if tb(v) is False:
            ff.append(b.f("OIX-105", "[" + sec + "] use ssl = " + v, fl, ln))
    mods = ini.get("/modules", {})
    for k in ("webserver",):
        if k in mods and tb(mods[k][0]):
            ff.append(b.f("OIX-106", "[/modules] WEBServer = " + mods[k][0], fl, mods[k][1]))
    for sec, v, ln in every("verify mode"):
        if v.strip().lower() in ("none", "0", "false"):
            ff.append(b.f("OIX-107", "[" + sec + "] verify mode = " + v, fl, ln))
    for sec, kv in ini.items():
        if sec.startswith("/settings/external scripts/") and ("scripts" in sec or "wrapped" in sec or "alias" in sec):
            for k, (v, ln) in kv.items():
                if k in ("command", "allow arguments"):
                    continue
                cmd = v
                if re.search(r"(?i)executionpolicy\s+bypass|-enc(odedcommand)?\s", cmd):
                    ff.append(b.f("OIX-090", "[" + sec + "] " + k + " = " + cmd[:70], fl, ln))
                else:
                    ff.extend(check_command_line(b, "[" + sec + "] " + k, cmd, fl, ln, b.base.parent))
    _safe_run(ff, lambda: check_perms(b, None), b.display)
    enabled = [k for k, (v, _l) in mods.items() if tb(v)]
    summary = {"role": "NSClient++", "sections": len([s for s in ini if s]),
               "modules": ", ".join(enabled)[:80] or "-",
               "allowed_hosts": ", ".join(v for _s, v, _l in ah)[:60] or "<unset>"}
    _ = ctx
    return ff, summary
