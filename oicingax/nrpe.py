from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import ipaddress
import os
import re

from .audit_helpers import _safe_run
from .bundle import Bundle, walk_files
from .config import CONFIG
from .knowledge_base import _INTERPRETERS, _TMP_DIRS, tb, tls_min_weak, weak_cipher_tokens
from .parsers import parse_kv
from .path_helpers import p_exists, p_isdir, p_isfile
from .perm_checks import check_perms, key_perm_issue, writable_by_others

# ═══════════════════════════════════════════════════════════════
# NRPE (nrpe.cfg + include / include_dir)
# ═══════════════════════════════════════════════════════════════


def _cidr_wide(h: str) -> bool:
    try:
        n = ipaddress.ip_network(h.strip(), strict=False)
    except ValueError:
        return False
    return (n.version == 4 and n.prefixlen <= 16) or (n.version == 6 and n.prefixlen <= 48)

def _cmd_tokens(cmd: str) -> List[str]:
    return [t for t in re.split(r"\s+", cmd.strip()) if t]

def check_command_line(b: Bundle, name: str, cmd: str, fl: str, ln: int, base: Path) -> List[Dict[str, Any]]:
    """Shared by NRPE / NSClient: shells, sudo, tmp paths, plugin perms."""
    out: List[Dict[str, Any]] = []
    toks = _cmd_tokens(cmd)
    if not toks:
        return out
    names = [os.path.basename(t.strip('"').lower()) for t in toks[:3]]
    bad = [n for n in names if n in _INTERPRETERS]
    if bad or "$(" in cmd or "`" in cmd or re.search(r"[;|&]\s*\S", cmd):
        out.append(b.f("OIX-090", name + ": " + cmd[:70], fl, ln))
    for t in toks:
        t2 = t.strip('"')
        if any(t2.startswith(x) for x in _TMP_DIRS):
            out.append(b.f("OIX-023", name + " → " + t2, fl, ln))
            break
    prog = toks[0].strip('"')
    if os.path.basename(prog) in ("sudo", "doas") and len(toks) > 1:
        prog = next((t.strip('"') for t in toks[1:] if not t.startswith("-")), prog)
    if prog.startswith("/") and CONFIG.get("check_perms", True):
        pp = b.ctx.real(prog, base)
        if p_exists(b.ctx, pp):
            iss = writable_by_others(b.ctx, pp)
            if iss:
                out.append(b.f("OIX-091", name + ": " + iss, fl, ln))
    return out

def load_nrpe(b: Bundle) -> List[Tuple[str, str, int, str]]:
    ctx = b.ctx
    kv: List[Tuple[str, str, int, str]] = []
    seen: Set[str] = set()

    def load(p: Path, depth: int) -> None:
        disp = ctx.display(p)
        if disp in seen or depth > 4:
            return
        seen.add(disp)
        txt = b.add(p)
        if txt is None:
            return
        for k, v, ln in parse_kv(txt):
            kv.append((k, v, ln, disp))
            if k == "include":
                ip = ctx.real(v, p.parent)
                if p_isfile(ctx, ip):
                    load(ip, depth + 1)
            elif k == "include_dir":
                ipd = ctx.real(v, p.parent)
                if p_isdir(ctx, ipd):
                    b.dirs.append(ipd)
                    for f in walk_files(ctx, ipd, (".cfg",), set(), 3):
                        load(f, depth + 1)

    load(b.base, 0)
    return kv

def audit_nrpe(b: Bundle) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ctx = b.ctx
    base = b.base.parent
    b.dirs.append(base)
    kv = load_nrpe(b)
    ff: List[Dict[str, Any]] = []
    main = b.display

    def g(k: str) -> Tuple[Optional[str], int, str]:
        val, ln, fl = None, 0, main
        for k2, v, l2, f2 in kv:
            if k2 == k:
                val, ln, fl = v, l2, f2
        return val, ln, fl

    db, ln, fl = g("dont_blame_nrpe")
    blame = bool(tb(db))
    if blame:
        ff.append(b.f("OIX-080", "dont_blame_nrpe=" + str(db), fl, ln))
    bs, bln, bfl = g("allow_bash_command_substitution")
    if tb(bs):
        ff.append(b.f("OIX-081", "allow_bash_command_substitution=" + str(bs), bfl, bln))
    if not blame and not tb(bs):
        ff.append(b.f("OIX-125", "dont_blame_nrpe=" + str(db or "0") + ", bash substitution off", fl, ln))
    ah, ln, fl = g("allowed_hosts")
    hosts = [h.strip() for h in (ah or "").split(",") if h.strip()]
    if not hosts or any(h in ("0.0.0.0/0", "::/0", "0.0.0.0", "*", "any") for h in hosts):
        ff.append(b.f("OIX-082", "allowed_hosts=" + (ah if ah is not None else "<unset>"), fl, ln))
    else:
        wide = [h for h in hosts if _cidr_wide(h)]
        if wide:
            ff.append(b.f("OIX-083", "allowed_hosts includes " + ", ".join(wide), fl, ln))
    sv, ln, fl = g("ssl_version")
    if sv and tls_min_weak(sv):
        ff.append(b.f("OIX-084", "ssl_version=" + sv, fl, ln))
    adh, ln, fl = g("ssl_use_adh")
    if adh and adh.strip() in ("1", "2"):
        ff.append(b.f("OIX-085", "ssl_use_adh=" + adh, fl, ln))
    cc, ln, fl = g("ssl_client_certs")
    if cc is None or cc.strip() == "0":
        ff.append(b.f("OIX-086", "ssl_client_certs=" + (cc if cc is not None else "<unset, default 0>"), fl, ln))
    cl, ln, fl = g("ssl_cipher_list")
    if cl:
        weak = weak_cipher_tokens(cl)
        if weak:
            ff.append(b.f("OIX-087", "ssl_cipher_list includes " + ", ".join(weak[:5]), fl, ln))
    nu, uln, ufl = g("nrpe_user")
    for k in ("nrpe_user", "nrpe_group"):
        v, ln, fl = g(k)
        if v and v.strip() in ("root", "0", "wheel"):
            ff.append(b.f("OIX-088", k + "=" + v, fl, ln))
    for k, v, ln, fl in kv:
        m = re.fullmatch(r"command\[([^\]]+)\]", k)
        if not m:
            continue
        name = "command[" + m.group(1) + "]"
        if blame and re.search(r"\$ARG\d+\$", v):
            ff.append(b.f("OIX-089", name + "=" + v[:70], fl, ln))
        ff.extend(check_command_line(b, name, v, fl, ln, base))
    v, ln, fl = g("debug")
    if tb(v):
        ff.append(b.f("OIX-092", "debug=" + str(v), fl, ln))
    v, ln, fl = g("server_address")
    if not v or v.strip() in ("0.0.0.0", "::", "*"):
        ff.append(b.f("OIX-093", "server_address=" + (v or "<unset>"), fl, ln))
    for k in ("include", "include_dir"):
        for k2, v2, ln2, fl2 in kv:
            if k2 == k:
                ip = ctx.real(v2, base)
                if p_exists(ctx, ip):
                    iss = writable_by_others(ctx, ip)
                    if iss:
                        ff.append(b.f("OIX-094", k + "=" + v2 + ": " + iss, fl2, ln2))
    v, ln, fl = g("allow_weak_random_seed")
    if tb(v):
        ff.append(b.f("OIX-095", "allow_weak_random_seed=" + str(v), fl, ln))
    v, ln, fl = g("command_timeout")
    if v and v.strip().isdigit() and int(v) > 300:
        ff.append(b.f("OIX-096", "command_timeout=" + v, fl, ln))
    crt, _l1, _f1 = g("ssl_cert_file")
    key, kln, kfl = g("ssl_privatekey_file")
    if not crt or not key:
        ff.append(b.f("OIX-097", "ssl_cert_file=" + str(crt) + " ssl_privatekey_file=" + str(key), main))
    if key and CONFIG.get("check_perms", True):
        kp = ctx.real(key, base)
        iss = key_perm_issue(ctx, kp)
        if iss:
            ff.append(b.f("OIX-114", iss, kfl, kln))
    _safe_run(ff, lambda: check_perms(b, (nu or "nagios").strip()), b.display)
    ncmd = sum(1 for k, _v, _l, _f in kv if k.startswith("command["))
    summary = {"role": "NRPE agent", "files": len(b.files), "commands": ncmd,
               "allowed_hosts": ah or "<unset>", "nrpe_user": nu or "<unset>",
               "dont_blame_nrpe": db or "0", "ssl_version": sv or "<default>"}
    return ff, summary
