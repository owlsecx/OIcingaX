from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re
import stat

from .audit_helpers import _safe_run
from .bundle import Bundle
from .knowledge_base import _TMP_DIRS, mask_secret, tb
from .parsers import htpasswd_kind, kv_last, parse_htpasswd, parse_kv
from .path_helpers import file_mode, p_exists, p_isdir, p_isfile
from .perm_checks import check_perms, writable_by_others

# ═══════════════════════════════════════════════════════════════
# NAGIOS CORE (nagios.cfg, cgi.cfg, htpasswd, resource.cfg)
# ═══════════════════════════════════════════════════════════════


_MACRO_CHARS = "`~$&|'\"<>"
_OBJNAME_CHARS = "`~!$%^&*|'\"<>?,()="

def _nagios_files(b: Bundle) -> Dict[str, Path]:
    ctx = b.ctx
    base = b.base if p_isdir(ctx, b.base) else b.base.parent
    out: Dict[str, Path] = {}
    main = b.base if p_isfile(ctx, b.base) else base / "nagios.cfg"
    if p_isfile(ctx, main):
        out["nagios.cfg"] = main
    for n in ("cgi.cfg",):
        if p_isfile(ctx, base / n):
            out[n] = base / n
    for n in ("htpasswd.users", "htpasswd", "passwd", "htpasswd.nagios"):
        if p_isfile(ctx, base / n):
            out["htpasswd"] = base / n
            break
    return out

def audit_nagios(b: Bundle) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ctx = b.ctx
    base = b.base if p_isdir(ctx, b.base) else b.base.parent
    b.dirs.append(base)
    files = _nagios_files(b)
    ff: List[Dict[str, Any]] = []
    kv: List[Tuple[str, str, int]] = []
    fl = ""
    if "nagios.cfg" in files:
        fl = ctx.display(files["nagios.cfg"])
        kv = parse_kv(b.add(files["nagios.cfg"]) or "")

    def g(k: str) -> Tuple[Optional[str], int]:
        return kv_last(kv, k)

    if kv:
        ce, ln = g("check_external_commands")
        if tb(ce):
            ff.append(b.f("OIX-060", "check_external_commands=" + str(ce), fl, ln))
            cf_, cln = g("command_file")
            if cf_:
                cp = ctx.real(cf_, base)
                iss = writable_by_others(ctx, cp) if p_exists(ctx, cp) or p_exists(ctx, cp.parent) else None
                if iss:
                    ff.append(b.f("OIX-061", "command_file " + cf_ + ": " + iss, fl, cln))
        for k in ("nagios_user", "nagios_group"):
            v, ln = g(k)
            if v and v.strip() in ("root", "0"):
                ff.append(b.f("OIX-065", k + "=" + v, fl, ln))
        v, ln = g("enable_environment_macros")
        if tb(v):
            ff.append(b.f("OIX-066", "enable_environment_macros=1", fl, ln))
        v, ln = g("illegal_macro_output_chars")
        miss = [c for c in _MACRO_CHARS if c not in (v or "")]
        if miss:
            ff.append(b.f("OIX-067", "missing: " + " ".join(miss) if v is not None else "illegal_macro_output_chars unset",
                          fl, ln))
        v, ln = g("illegal_object_name_chars")
        miss = [c for c in _OBJNAME_CHARS if c not in (v or "")]
        if miss:
            ff.append(b.f("OIX-075", "missing: " + " ".join(miss) if v is not None else "illegal_object_name_chars unset",
                          fl, ln))
        for k in ("check_result_path", "temp_file", "temp_path"):
            v, ln = g(k)
            if v and any((v.rstrip("/") + "/").startswith(t) for t in _TMP_DIRS):
                ff.append(b.f("OIX-068", k + "=" + v, fl, ln))
        v, ln = g("debug_level")
        if v and v.strip() not in ("0", ""):
            ff.append(b.f("OIX-069", "debug_level=" + v, fl, ln))
        rf, rln = g("resource_file")
        if rf:
            rp = ctx.real(rf, base)
            if p_isfile(ctx, rp):
                rt = b.add(rp) or ""
                secrets = [k for k, _v, _l in parse_kv(rt) if re.fullmatch(r"\$USER([2-9]|\d\d+)\$", k)]
                m = file_mode(ctx, rp) or 0
                if secrets and m & stat.S_IROTH:
                    ff.append(b.f("OIX-073", rf + " mode " + oct(m)[2:].zfill(4) + " defines " + ", ".join(secrets[:4]),
                                  ctx.display(rp)))
                if secrets:
                    b.secret_files.add(ctx.display(rp))
    # cgi.cfg
    cgi_ok = False
    if "cgi.cfg" in files:
        cfl = ctx.display(files["cgi.cfg"])
        ckv = parse_kv(b.add(files["cgi.cfg"]) or "")
        ua, ln = kv_last(ckv, "use_authentication")
        if ua is not None and tb(ua) is False:
            ff.append(b.f("OIX-062", "use_authentication=" + ua, cfl, ln))
        else:
            cgi_ok = True
        for k, v, ln in ckv:
            if k.startswith("authorized_for_") and "*" in [x.strip() for x in v.split(",")]:
                cgi_ok = False
                ff.append(b.f("OIX-063", k + "=" + v, cfl, ln))
        du, ln = kv_last(ckv, "default_user_name")
        if du:
            cgi_ok = False
            ff.append(b.f("OIX-064", "default_user_name=" + du, cfl, ln))
        if cgi_ok:
            ff.append(b.f("OIX-127", "use_authentication enabled, no wildcard grants", cfl))
    # htpasswd
    if "htpasswd" in files:
        hfl = ctx.display(files["htpasswd"])
        txt = b.add(files["htpasswd"]) or ""
        b.secret_files.add(hfl)
        for user, h, ln in parse_htpasswd(txt):
            kind = htpasswd_kind(h)
            if kind == "empty":
                ff.append(b.f("OIX-072", "user " + user, hfl, ln))
            elif kind in ("plaintext", "des"):
                ff.append(b.f("OIX-070", "user " + user + " hash type " + kind + " (" + mask_secret(h) + ")", hfl, ln))
            elif kind in ("md5", "sha1"):
                ff.append(b.f("OIX-071", "user " + user + " hash type " + kind, hfl, ln))
            if user == "nagiosadmin":
                ff.append(b.f("OIX-074", "user nagiosadmin present (" + kind + ")", hfl, ln))
    nu, _ = g("nagios_user")
    _safe_run(ff, lambda: check_perms(b, (nu or "nagios").strip()), b.display)
    summary = {"role": "Nagios Core", "files": ", ".join(sorted(files)) or "-",
               "external_cmds": str(g("check_external_commands")[0]),
               "nagios_user": str(nu), "command_file": str(g("command_file")[0])}
    return ff, summary
