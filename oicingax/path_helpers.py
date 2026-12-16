from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional
import os
import pwd
import stat

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware, symlink-safe)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self._users: Optional[Dict[int, str]] = None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the monitored host to a path on this machine."""
        p = (p or "").strip().strip('"').strip("'")
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(Path(os.path.abspath(real_path)).relative_to(self.root))
            except ValueError:
                return str(real_path)
        return str(real_path)

    def resolve(self, p: Path, hops: int = 10) -> Path:
        """Follow symlinks manually so absolute link targets stay inside --root."""
        cur = Path(os.path.abspath(p))
        for _ in range(hops):
            try:
                if not cur.is_symlink():
                    return cur
                t = os.readlink(cur)
            except OSError:
                return cur
            nxt = self.real(t) if os.path.isabs(t) else cur.parent / t
            cur = Path(os.path.abspath(nxt))
        return cur

    def user_name(self, uid: int) -> Optional[str]:
        if self._users is None:
            self._users = {}
            passwd = self.real("/etc/passwd") if self.root else Path("/etc/passwd")
            try:
                for ln in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = ln.split(":")
                    if len(parts) >= 3 and parts[2].isdigit():
                        self._users.setdefault(int(parts[2]), parts[0])
            except OSError:
                pass
            if not self._users and not self.root:
                try:
                    import pwd
                    for e in pwd.getpwall():
                        self._users.setdefault(e.pw_uid, e.pw_name)
                except (ImportError, KeyError):
                    pass
        return self._users.get(uid)

def _lstat_follow(ctx: Ctx, p: Path) -> Optional[os.stat_result]:
    try:
        return os.stat(ctx.resolve(p), follow_symlinks=False)
    except OSError:
        return None

def file_mode(ctx: Ctx, p: Path) -> Optional[int]:
    st = _lstat_follow(ctx, p)
    return None if st is None else stat.S_IMODE(st.st_mode)

def p_exists(ctx: Ctx, p: Path) -> bool:
    return _lstat_follow(ctx, p) is not None

def p_isdir(ctx: Ctx, p: Path) -> bool:
    st = _lstat_follow(ctx, p)
    return st is not None and stat.S_ISDIR(st.st_mode)

def p_isfile(ctx: Ctx, p: Path) -> bool:
    st = _lstat_follow(ctx, p)
    return st is not None and (stat.S_ISREG(st.st_mode) or stat.S_ISFIFO(st.st_mode))

def read_text(ctx: Ctx, p: Path, limit: int = 4 * 1024 * 1024) -> str:
    rp = ctx.resolve(p)
    st = os.stat(rp, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("not a regular file")
    with open(rp, "rb") as f:
        data = f.read(limit)
    return data.decode("utf-8", errors="replace")

def list_dir(ctx: Ctx, d: Path) -> List[Path]:
    rd = ctx.resolve(d)
    try:
        return sorted(rd / n for n in os.listdir(rd))
    except OSError:
        return []
