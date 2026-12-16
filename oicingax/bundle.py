from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import os
import stat

from .config import CONFIG
from .knowledge_base import _I2_SECRET_LINE_RE, _SECRET_LINE_RE
from .path_helpers import Ctx, list_dir, p_isdir, read_text
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# BUNDLE — the set of files that make up one audited target
# ═══════════════════════════════════════════════════════════════


class Bundle:
    def __init__(self, product: str, base: Path, ctx: Ctx) -> None:
        self.product = product
        self.base = base
        self.ctx = ctx
        self.display = ctx.display(base) + ("/" if p_isdir(ctx, base) else "")
        self.files: Dict[str, Tuple[Path, str]] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.secret_files: Set[str] = set()
        self.dirs: List[Path] = []

    def add(self, p: Path) -> Optional[str]:
        disp = self.ctx.display(p)
        if disp in self.files:
            return self.files[disp][1]
        if len(self.files) >= int(CONFIG.get("max_files", 600)):
            return None
        try:
            txt = read_text(self.ctx, p)
        except (OSError, UnicodeError) as e:
            self.read_errors.append((disp, type(e).__name__ + ": " + str(e)))
            return None
        self.files[disp] = (p, txt)
        if (_I2_SECRET_LINE_RE if self.product == "icinga2" else _SECRET_LINE_RE).search(txt):
            self.secret_files.add(disp)
        return txt

    def f(self, rid: str, evidence: str = "", file: str = "", line: int = 0, **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=file or self.display, line=line, **kw)

def walk_files(ctx: Ctx, d: Path, suffixes: Tuple[str, ...], skip_dirs: Set[str], depth: int = 6) -> List[Path]:
    out: List[Path] = []
    if depth < 0:
        return out
    for p in list_dir(ctx, d):
        rp = ctx.resolve(p)
        try:
            st = os.stat(rp, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            if p.name in skip_dirs or p.is_symlink():
                continue
            out.extend(walk_files(ctx, p, suffixes, skip_dirs, depth - 1))
        elif stat.S_ISREG(st.st_mode) and p.name.endswith(suffixes):
            out.append(p)
    return out

def infer_root(ctx: Ctx, base: Path, tail: Tuple[str, ...]) -> Ctx:
    """If no --root was given but base looks like <x>/etc/icinga2 inside a copied tree, use <x>."""
    if ctx.root:
        return ctx
    parts = Path(os.path.abspath(base)).parts
    if len(parts) > len(tail) + 1 and tuple(parts[-len(tail):]) == tail:
        cand = Path(*parts[:-len(tail)])
        if str(cand) != "/":
            n = Ctx(str(cand))
            return n
    return ctx
