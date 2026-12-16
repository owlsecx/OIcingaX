from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .audit_helpers import _safe_run
from .bundle import Bundle, infer_root
from .knowledge_base import host_is_local, mask_secret, password_issue, tb
from .parsers import parse_ini
from .path_helpers import p_isdir, p_isfile
from .perm_checks import check_perms

# ═══════════════════════════════════════════════════════════════
# ICINGA WEB 2
# ═══════════════════════════════════════════════════════════════


_IW2_FILES = ("resources.ini", "authentication.ini", "roles.ini", "config.ini", "groups.ini",
              "modules/monitoring/commandtransports.ini", "modules/monitoring/backends.ini",
              "modules/icingadb/commandtransports.ini", "modules/icingadb/config.ini",
              "modules/director/config.ini")

def audit_icingaweb2(b: Bundle) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ctx = b.ctx = infer_root(b.ctx, b.base, ("etc", "icingaweb2"))
    base = b.base if p_isdir(ctx, b.base) else b.base.parent
    b.dirs.append(base)
    ini: Dict[str, Dict[str, Dict[str, Tuple[str, int]]]] = {}
    for rel in _IW2_FILES:
        p = base / rel
        if p_isfile(ctx, p):
            t = b.add(p)
            if t is not None:
                ini[rel] = parse_ini(t)
    ff: List[Dict[str, Any]] = []
    disp = lambda rel: ctx.display(base / rel)  # noqa: E731
    res = ini.get("resources.ini", {})
    n_db = n_ldap = 0
    for sec, kv in res.items():
        if not sec:
            continue
        typ = kv.get("type", ("", 0))[0].lower()
        host = kv.get("host", kv.get("hostname", ("localhost", 0)))[0]
        fl = disp("resources.ini")
        for pk in ("password", "bind_pw"):
            if pk in kv:
                pw, ln = kv[pk]
                iss = password_issue(pw)
                if iss:
                    ff.append(b.f("OIX-051", "[" + sec + "] " + pk + ": " + iss + " (" + mask_secret(pw) + ")", fl, ln))
                else:
                    ff.append(b.f("OIX-050", "[" + sec + "] " + pk + " = " + mask_secret(pw), fl, ln))
        if typ == "db":
            n_db += 1
            if not host_is_local(host) and not tb(kv.get("use_ssl", ("0", 0))[0]):
                ff.append(b.f("OIX-052", "[" + sec + "] host = " + host + " use_ssl off", fl,
                              kv.get("host", ("", 0))[1]))
            if tb(kv.get("ssl_do_not_verify_server_cert", ("0", 0))[0]):
                ff.append(b.f("OIX-054", "[" + sec + "] ssl_do_not_verify_server_cert = 1", fl,
                              kv["ssl_do_not_verify_server_cert"][1]))
        elif typ == "ldap":
            n_ldap += 1
            enc = kv.get("encryption", ("none", 0))[0].lower() or "none"
            port = kv.get("port", ("389", 0))[0]
            if enc in ("none", "plain", "") and port != "636" and not host_is_local(host) \
                    and not host.lower().startswith("ldaps://"):
                ff.append(b.f("OIX-053", "[" + sec + "] host = " + host + " encryption = " + enc, fl,
                              kv.get("encryption", kv.get("hostname", ("", 0)))[1]))
            if tb(kv.get("insecure", ("0", 0))[0]):
                ff.append(b.f("OIX-054", "[" + sec + "] insecure = 1", fl, kv["insecure"][1]))
    for sec, kv in ini.get("authentication.ini", {}).items():
        if kv.get("backend", ("", 0))[0].lower() == "external":
            ff.append(b.f("OIX-057", "[" + sec + "] backend = external", disp("authentication.ini"), kv["backend"][1]))
    roles = [(s, kv) for s, kv in ini.get("roles.ini", {}).items() if s]
    wild = False
    for sec, kv in roles:
        fl = disp("roles.ini")
        perms = [x.strip() for x in kv.get("permissions", ("", 0))[0].split(",")]
        if "*" in perms:
            ff.append(b.f("OIX-055", "[" + sec + "] permissions = *", fl, kv["permissions"][1]))
        for k in ("users", "groups"):
            if "*" in [x.strip() for x in kv.get(k, ("", 0))[0].split(",")]:
                wild = True
                ff.append(b.f("OIX-056", "[" + sec + "] " + k + " = *", fl, kv[k][1]))
    if roles and not wild:
        ff.append(b.f("OIX-128", str(len(roles)) + " role(s), none wildcard-assigned", disp("roles.ini")))
    cfg = ini.get("config.ini", {})
    st = cfg.get("global", {}).get("show_stacktraces")
    if st and tb(st[0]):
        ff.append(b.f("OIX-058", "[global] show_stacktraces = 1", disp("config.ini"), st[1]))
    lv = cfg.get("logging", {}).get("level")
    if lv and lv[0].lower() == "debug":
        ff.append(b.f("OIX-058", "[logging] level = DEBUG", disp("config.ini"), lv[1]))
    for rel in ("modules/monitoring/commandtransports.ini", "modules/icingadb/commandtransports.ini"):
        for sec, kv in ini.get(rel, {}).items():
            if kv.get("transport", ("", 0))[0].lower() != "api":
                continue
            pw = kv.get("password")
            if pw:
                iss = password_issue(pw[0])
                if iss:
                    ff.append(b.f("OIX-059", "[" + sec + "] api password: " + iss + " (" + mask_secret(pw[0]) + ")",
                                  disp(rel), pw[1]))
                else:
                    ff.append(b.f("OIX-050", "[" + sec + "] api password = " + mask_secret(pw[0]), disp(rel), pw[1]))
            port = kv.get("port", ("5665", 0))[0]
            if port in ("80", "8080"):
                ff.append(b.f("OIX-059", "[" + sec + "] port = " + port, disp(rel), kv["port"][1]))
    _safe_run(ff, lambda: check_perms(b, None), b.display)
    summary = {"role": "Icinga Web 2", "files": ", ".join(sorted(ini))[:80], "db_resources": n_db,
               "ldap_resources": n_ldap, "roles": len(roles),
               "auth_backends": ", ".join(kv.get("backend", ("?", 0))[0] for s, kv in
                                          ini.get("authentication.ini", {}).items() if s) or "-"}
    return ff, summary
