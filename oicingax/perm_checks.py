from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import stat

from .bundle import Bundle
from .config import CONFIG
from .knowledge_base import _KNOWN_OWNERS
from .path_helpers import Ctx, _lstat_follow, file_mode, p_isdir

# ═══════════════════════════════════════════════════════════════
# GENERIC FILE PERMISSION / OWNERSHIP CHECKS
# ═══════════════════════════════════════════════════════════════


def check_perms(b: Bundle, daemon_user: Optional[str] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    ctx = b.ctx
    for disp, (p, _t) in b.files.items():
        st = _lstat_follow(ctx, p)
        if st is None:
            continue
        m = stat.S_IMODE(st.st_mode)
        ev = disp + " mode " + oct(m)[2:].zfill(4)
        if m & stat.S_IWOTH:
            out.append(b.f("OIX-110", ev, disp))
        elif m & stat.S_IWGRP:
            out.append(b.f("OIX-111", ev, disp))
        if disp in b.secret_files and m & stat.S_IROTH:
            out.append(b.f("OIX-112", ev, disp))
        if CONFIG.get("check_owners", True):
            name = ctx.user_name(st.st_uid)
            if name is None or name not in _KNOWN_OWNERS:
                out.append(b.f("OIX-115", disp + " owner " + (name or ("uid " + str(st.st_uid))), disp))
            elif daemon_user and name == daemon_user and daemon_user != "root" and m & stat.S_IWUSR:
                out.append(b.f("OIX-116", disp + " owner " + name + " mode " + oct(m)[2:].zfill(4), disp))
    seen: Set[str] = set()
    for d in b.dirs + [b.base if p_isdir(ctx, b.base) else b.base.parent]:
        dd = ctx.display(d)
        if dd in seen:
            continue
        seen.add(dd)
        m2 = file_mode(ctx, d)
        if m2 is not None and m2 & stat.S_IWOTH and not m2 & stat.S_ISVTX:
            out.append(b.f("OIX-113", dd + " mode " + oct(m2)[2:].zfill(4), dd))
    return out

def key_perm_issue(ctx: Ctx, p: Path) -> Optional[str]:
    m = file_mode(ctx, p)
    if m is None:
        return None
    if m & (stat.S_IRGRP | stat.S_IROTH | stat.S_IWGRP | stat.S_IWOTH):
        return ctx.display(p) + " mode " + oct(m)[2:].zfill(4)
    return None

def writable_by_others(ctx: Ctx, p: Path) -> Optional[str]:
    """World-writable file, or a non-sticky world-writable parent directory."""
    m = file_mode(ctx, p)
    if m is not None and m & stat.S_IWOTH:
        return ctx.display(p) + " mode " + oct(m)[2:].zfill(4)
    par = ctx.resolve(p).parent
    m2 = file_mode(ctx, par)
    if m2 is not None and m2 & stat.S_IWOTH and not m2 & stat.S_ISVTX:
        return ctx.display(par) + "/ mode " + oct(m2)[2:].zfill(4)
    return None
