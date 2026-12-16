from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import CATEGORIES, PRODUCTS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .knowledge_base import mask_secret, password_issue
from .parsers import htpasswd_kind
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_export, offer_save
from .scoring import audit_targets, filter_min
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = True) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

_PRODUCT_HINTS: Dict[str, str] = {
    "icinga2": "Icinga 2 config directory (e.g. /etc/icinga2) or a single .conf file.",
    "icingaweb2": "Icinga Web 2 config directory (e.g. /etc/icingaweb2).",
    "nagios": "nagios.cfg or its directory (cgi.cfg / htpasswd.users are picked up alongside).",
    "nrpe": "nrpe.cfg (include / include_dir files are followed).",
    "nsclient": "nsclient.ini.",
}

def _module_audit_product(product: str) -> None:
    print_header("Audit " + PRODUCTS[product])
    hint(_PRODUCT_HINTS[product])
    p = _ask_path("Path")
    if p:
        _run_and_show({product: [p]}, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering monitoring configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base, ctx), "discovering")
    if not any(found.values()):
        warn("No Icinga / Nagios / NRPE / NSClient++ configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(10) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        ctx = Ctx(str(p))
        _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /usr/local, /srv ... Read-only, no commands, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    ch = menu_choice({str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_password_check() -> None:
    print_header("Password / hash strength checker")
    hint("Checks a password or an htpasswd hash offline; nothing is stored or printed in full.")
    v = ask("Password or htpasswd hash")
    if not v:
        return
    if v.startswith(("$", "{")):
        kind = htpasswd_kind(v)
        lvl = {"bcrypt": "pass", "modern": "pass", "sha-crypt": "low", "md5": "medium", "sha1": "medium"}.get(kind, "high")
        print("  │ " + sev_label(lvl) + " hash type: " + kind)
        return
    iss = password_issue(v)
    if iss:
        print("  │ " + sev_label("high") + " " + iss + " (" + mask_secret(v) + ")")
    else:
        ok("No weakness detected (" + mask_secret(v) + ", " + str(len(v)) + " chars)")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules (" + str(sum(1 for r in RULES.values() if r["severity"] not in ("info", "pass"))) +
         " detections).")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OIX-080 or 80)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    (ok if rc == 0 else err)("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    ch = menu_choice({str(i): PRODUCTS[k] for i, k in enumerate(keys, 1)}, "Template")
    if not ch:
        return
    key = keys[int(ch) - 1]
    text = template_text(key)
    print(color(text, C.GREEN))
    offer_save(text, "oicingax-" + key + "-hardened.txt")

def module_settings() -> None:
    while True:
        print_header("Settings  (" + str(_CONFIG_FILE) + ")")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                nv: Any = v
                if isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity" and v not in SEVERITIES:
                    raise ValueError("one of " + ", ".join(SEVERITIES))
                elif k == "fail_on" and v not in SEVERITIES + ["none"]:
                    raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OIcingaX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified; no commands, no network connections.")
    hint("Covers Icinga 2, Icinga Web 2, Nagios Core (+CGI/htpasswd), NRPE and NSClient++.")
    hint("Secrets (passwords, ticket salts, hashes) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
