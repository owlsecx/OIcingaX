from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict
import re

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .exports import EXPORTERS
from .ui_primitives import ask, confirm, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = ask("Save to file? [y/N]").lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    for _k, _lbl, _hint in (("1", "Default directory", _sd), ("2", "Current directory", _cwd),
                            ("3", "Home directory   ", _home), ("4", "Custom path      ", "enter full path")):
        print(f"  {color('[' + _k + ']', C.GREEN)} {color(_lbl, C.WHITE)}  " + color("(" + _hint + ")", C.DIM))
    print()
    loc_ch = ask("Choose location", "1")
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = ask("Full save path (file or directory)").strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = ask("Filename", default_name)
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        if not confirm("File exists: " + str(target) + ". Overwrite?", False):
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not result or not result.get("reports"):
        return
    print()
    if not confirm("Export report?", False):
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    ch = ask("Format", "1")
    try:
        fmt = keys[int(ch) - 1]
    except (ValueError, IndexError):
        warn("Invalid choice — using TXT.")
        fmt = "txt"
    fn, ext = EXPORTERS[fmt]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "oicingax-" + (label or "audit") + "-" + ts
    data = fn(result)
    offer_save(data, base + ext, ask_first=False)

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(s).name or "audit")[:60]
