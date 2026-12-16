from __future__ import annotations

import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import _module_audit_product, module_about, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_password_check, module_rules, module_scan_local, module_settings
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1", C.GREEN,   "Audit Icinga 2",       "/etc/icinga2 directory or .conf"),
    ("2", C.GREEN,   "Audit Icinga Web 2",   "/etc/icingaweb2 directory"),
    ("3", C.GREEN,   "Audit Nagios Core",    "nagios.cfg / cgi.cfg / htpasswd"),
    ("4", C.GREEN,   "Audit NRPE",           "nrpe.cfg + includes"),
    ("5", C.GREEN,   "Audit NSClient++",     "nsclient.ini"),
    ("6", C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("7", C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("8", C.CYAN,    "Category View",        "re-show last findings by category"),
    ("9", C.CYAN,    "Password Checker",     "password / htpasswd hash strength"),
    ("T", C.MAGENTA, "Hardened Templates",   "secure baselines per product"),
    ("R", C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E", C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D", C.BLUE,    "Self-Test Demo",       "weak vs hardened trees"),
    ("S", C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A", C.YELLOW,  "About",                "version & scoring model"),
    ("X", C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_product("icinga2"),
    "2": lambda: _module_audit_product("icingaweb2"),
    "3": lambda: _module_audit_product("nagios"),
    "4": lambda: _module_audit_product("nrpe"),
    "5": lambda: _module_audit_product("nsclient"),
    "6": module_audit_root,
    "7": module_scan_local,
    "8": module_category_view,
    "9": module_password_check,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
                return
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
