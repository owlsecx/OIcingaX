from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import os
import stat

from .config import CONFIG
from .finding_model import PRODUCTS
from .path_helpers import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_DISCOVERY_SUBROOTS: Tuple[str, ...] = ("etc", "opt", "usr/local", "srv", "Program Files", "Program Files (x86)",
                                        "ProgramData")
_DISCOVERY_SKIP: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "features-available", "share",
                             "lib", "lib64", "include", "man", "src", "cache", "log", "logs", "python3", "perl5"}

def discover(root: Path, ctx: Optional[Ctx] = None) -> Dict[str, List[Path]]:
    ctx = ctx or Ctx(None)
    found: Dict[str, List[Path]] = {k: [] for k in PRODUCTS}
    max_depth = int(CONFIG.get("max_depth", 7))
    budget = [int(CONFIG.get("max_files", 600)) * 50]

    def walk(d: Path, depth: int) -> None:
        if depth > max_depth or budget[0] <= 0:
            return
        names = []
        try:
            names = sorted(os.listdir(d))
        except OSError:
            return
        budget[0] -= len(names)
        nameset = set(names)
        if d.name == "icinga2" and "icinga2.conf" in nameset:
            found["icinga2"].append(d)
            return
        if "icingaweb" in d.name and nameset & {"resources.ini", "roles.ini", "authentication.ini"}:
            found["icingaweb2"].append(d)
            return
        for n in names:
            p = d / n
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                if n not in _DISCOVERY_SKIP:
                    walk(p, depth + 1)
            elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                if n == "nagios.cfg":
                    found["nagios"].append(p)
                elif n == "nrpe.cfg":
                    found["nrpe"].append(p)
                elif n.lower() == "nsclient.ini":
                    found["nsclient"].append(p)

    for sub in _DISCOVERY_SUBROOTS:
        sp = root / sub
        if sp.is_dir() and not sp.is_symlink():
            walk(sp, 1)
    for k in found:
        found[k] = sorted(set(found[k]))
    return found

def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    if p.is_dir():
        if (p / "icinga2.conf").exists():
            return "icinga2"
        if any((p / x).exists() for x in ("resources.ini", "roles.ini", "authentication.ini")):
            return "icingaweb2"
        if (p / "nagios.cfg").exists():
            return "nagios"
        return None
    if n == "nrpe.cfg" or (n.endswith(".cfg") and "nrpe" in n):
        return "nrpe"
    if n == "nagios.cfg" or n == "cgi.cfg":
        return "nagios"
    if n == "nsclient.ini":
        return "nsclient"
    if n.endswith(".conf"):
        return "icinga2"
    if n.endswith(".ini"):
        return "icingaweb2"
    return None
