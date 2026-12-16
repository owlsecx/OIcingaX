from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import classify_path, discover
from .exports import EXPORTERS, _md_esc
from .finding_model import PRODUCTS, SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets, filter_min, worst_severity

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OIcingaX --icinga2 /etc/icinga2                        audit an Icinga 2 config tree
  OIcingaX --icingaweb2 /etc/icingaweb2                  audit Icinga Web 2
  OIcingaX --nagios /usr/local/nagios/etc/nagios.cfg     nagios.cfg + cgi.cfg + htpasswd.users
  OIcingaX --nrpe /etc/nagios/nrpe.cfg                   audit an NRPE agent (includes followed)
  OIcingaX --nsclient nsclient.ini                       audit an NSClient++ agent
  OIcingaX --root /mnt/image                             discover & audit an offline tree
  OIcingaX --scan                                        discover configs on this host
  OIcingaX --root /mnt/img --sarif -o oicingax.sarif --min-severity medium --fail-on high
  OIcingaX --list-rules --format md
  OIcingaX --explain OIX-080
  OIcingaX --template nrpe > nrpe-hardened.cfg
  OIcingaX --demo                                        self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(11) +
                 r["category"].ljust(10) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = Path(c).expanduser()
    if ctx.root and c.startswith("/") and not p.exists():
        p = ctx.real(c)
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OIcingaX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OIcingaX — offline, read-only Icinga 2 / Icinga Web 2 / Nagios / NRPE / NSClient++ "
                    "configuration hardening auditor")
    for prod, mv, hp in (("icinga2", "DIR/FILE", "Icinga 2 config directory or .conf file"),
                         ("icingaweb2", "DIR", "Icinga Web 2 config directory"),
                         ("nagios", "FILE/DIR", "nagios.cfg or its directory"),
                         ("nrpe", "FILE", "nrpe.cfg"),
                         ("nsclient", "FILE", "nsclient.ini")):
        parser.add_argument("--" + prod, metavar=mv, action="append", help=hp + " (repeatable)")
    parser.add_argument("paths", nargs="*", help="files / directories, product auto-detected")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], metavar="SEV",
                        help="exit 2 if any finding is at/above SEV (critical/high/medium/low/info)")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format (txt/md/json/csv/sarif)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--txt", action="store_true", help="plain-text report (for files / pipes)")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission / ownership checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OIX-080)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print hardened configuration template(s)")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OIcingaX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
        CONFIG["check_owners"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets: Dict[str, List[Path]] = {k: [] for k in PRODUCTS}
    for key in PRODUCTS:
        for c in getattr(args, key) or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[key].append(p)
    for c in args.paths:
        p = _resolve_input(ctx, c)
        kind = classify_path(p) if p else None
        if p is None or kind is None:
            print(f"[ERROR] cannot classify / not found: {c} (use --icinga2/--nrpe/...)", file=sys.stderr)
            return 1
        targets[kind].append(p)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base, ctx)
        known = {str(p.resolve()) for g in targets.values() for p in g}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    targets[k].append(p)
        if not any(found.values()):
            print(f"[!] no monitoring configs discovered under {base}", file=sys.stderr)
    if not any(targets.values()):
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output or args.txt:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
