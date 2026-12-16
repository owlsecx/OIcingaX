from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import difflib
import os
import re
import stat

from .audit_helpers import _safe_run
from .bundle import Bundle, infer_root, walk_files
from .config import CONFIG
from .knowledge_base import _I2_SECRET_CONST_RE, _SHELLS, _TICKET_SALT_DEFAULTS, _TMP_DIRS, host_is_local, host_is_public, mask_secret, password_issue, tls_min_weak, weak_cipher_tokens
from .parsers import I2Doc, i2_bool, i2_num, i2_str, i2_strings, i2_value
from .path_helpers import file_mode, list_dir, p_isdir, p_isfile
from .perm_checks import check_perms, key_perm_issue

# ═══════════════════════════════════════════════════════════════
# ICINGA 2
# ═══════════════════════════════════════════════════════════════


_I2_SKIP_DIRS = {"features-available", "scripts", "repository.d", ".git"}

_I2_DB_TYPES = ("IdoMysqlConnection", "IdoPgsqlConnection", "IcingaDB")
_I2_WRITER_TYPES = ("InfluxdbWriter", "Influxdb2Writer", "ElasticsearchWriter", "GelfWriter", "OpenTsdbWriter")
_I2_TLS_ATTR = {"IdoMysqlConnection": "enable_ssl", "IcingaDB": "enable_tls", "InfluxdbWriter": "ssl_enable",
                "Influxdb2Writer": "ssl_enable", "ElasticsearchWriter": "enable_tls", "GelfWriter": "enable_tls",
                "OpenTsdbWriter": "enable_tls"}
_I2_DEFAULT_HOST = {"IdoMysqlConnection": "localhost", "IdoPgsqlConnection": "localhost", "IcingaDB": "127.0.0.1",
                    "InfluxdbWriter": "127.0.0.1", "Influxdb2Writer": "127.0.0.1", "ElasticsearchWriter": "127.0.0.1",
                    "GelfWriter": "127.0.0.1", "OpenTsdbWriter": "127.0.0.1", "GraphiteWriter": "127.0.0.1"}

def load_icinga2(b: Bundle) -> I2Doc:
    ctx = b.ctx
    doc = I2Doc()
    if p_isdir(ctx, b.base):
        b.dirs.append(b.base)
        files = walk_files(ctx, b.base, (".conf",), _I2_SKIP_DIRS, int(CONFIG.get("max_depth", 7)))
        files.sort(key=lambda p: (0 if p.name in ("constants.conf", "icinga2.conf") else 1, str(p)))
        for sub in ("conf.d", "zones.d", "features-enabled"):
            if p_isdir(ctx, b.base / sub):
                b.dirs.append(b.base / sub)
    else:
        files = [b.base]
        sib = b.base.parent / "constants.conf"
        if b.base.name != "constants.conf" and p_isfile(ctx, sib):
            files.insert(0, sib)
    for p in files:
        txt = b.add(p)
        if txt is not None:
            doc.parse(txt, ctx.display(p))
    return doc

def i2_attr(o: Dict[str, Any], key: str) -> Tuple[Optional[str], int]:
    v = o["attrs"].get(key)
    return (v[0], v[1]) if v else (None, o["line"])

def check_i2_listener(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for o in d.of_type("ApiListener"):
        fl = o["file"]
        for key, rid in (("accept_config", "OIX-001"), ("accept_commands", "OIX-002")):
            raw, ln = i2_attr(o, key)
            if i2_bool(raw):
                out.append(b.f(rid, key + " = true", fl, ln))
        raw, ln = i2_attr(o, "ticket_salt")
        if raw is not None:
            lit = i2_str(raw)
            if lit is not None:
                out.append(b.f("OIX-003", "ticket_salt = " + mask_secret(lit), fl, ln))
                if lit.lower() in _TICKET_SALT_DEFAULTS or len(lit) < 16:
                    out.append(b.f("OIX-004", "inline ticket_salt " + mask_secret(lit) + " (" + str(len(lit)) +
                                   " chars)", fl, ln))
        raw, ln = i2_attr(o, "bind_host")
        bh = i2_str(raw) if raw is not None else None
        if raw is None or (bh is not None and bh.strip() in ("", "0.0.0.0", "::", "*", "[::]")):
            out.append(b.f("OIX-005", "bind_host " + ("unset (all interfaces)" if raw is None else "= " + str(bh)),
                           fl, ln))
        raw, ln = i2_attr(o, "tls_protocolmin")
        if raw is not None:
            v = i2_str(raw) or raw
            if tls_min_weak(v):
                out.append(b.f("OIX-006", "tls_protocolmin = " + str(v), fl, ln))
            else:
                out.append(b.f("OIX-126", "tls_protocolmin = " + str(v), fl, ln))
        raw, ln = i2_attr(o, "cipher_list")
        if raw is not None:
            weak = weak_cipher_tokens(i2_str(raw) or raw)
            if weak:
                out.append(b.f("OIX-007", "cipher_list includes " + ", ".join(weak[:5]), fl, ln))
        raw, ln = i2_attr(o, "access_control_allow_origin")
        if raw is not None and "*" in i2_strings(raw) + [i2_str(raw) or ""]:
            out.append(b.f("OIX-008", "access_control_allow_origin = " + raw[:60], fl, ln))
        raw, ln = i2_attr(o, "max_anonymous_clients")
        nv = i2_num(raw)
        if nv is not None and (nv < 0 or nv > 5000):
            out.append(b.f("OIX-009", "max_anonymous_clients = " + str(int(nv)), fl, ln))
        raw, ln = i2_attr(o, "crl_path")
        if raw is None:
            out.append(b.f("OIX-010", "ApiListener \"" + o["name"] + "\" has no crl_path", fl, o["line"]))
        for k in ("key_path", "ca_path"):
            raw, ln = i2_attr(o, k)
            pth = i2_str(raw) if raw else None
            if k == "key_path" and pth:
                iss = key_perm_issue(b.ctx, b.ctx.real(pth, b.base if p_isdir(b.ctx, b.base) else b.base.parent))
                if iss:
                    out.append(b.f("OIX-114", iss, fl, ln))
    return out

_BROAD_PERMS_RE = re.compile(r"^(\*/\*|objects/\*|objects/(create|modify|delete)/\*|config/(modify|\*)|actions/\*|"
                             r"objects/(create|modify|delete)/(CheckCommand|EventCommand|NotificationCommand))$")

def check_i2_apiusers(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for o in d.of_type("ApiUser"):
        fl = o["file"]
        tag = "ApiUser \"" + o["name"] + "\""
        raw, ln = i2_attr(o, "password")
        if raw is not None:
            val, how = i2_value(d, raw)
            issue = password_issue(val) if val is not None else None
            if issue:
                out.append(b.f("OIX-012", tag + ": " + issue + " (" + mask_secret(val) + ", " + how + ")", fl, ln))
            elif how == "literal":
                out.append(b.f("OIX-015", tag + " password = " + mask_secret(val), fl, ln))
        raw, ln = i2_attr(o, "permissions")
        if raw is not None:
            perms = re.findall(r'permission\s*=\s*"([^"]*)"', raw) if "permission" in raw else i2_strings(raw)
            if "*" in perms:
                out.append(b.f("OIX-011", tag + " permissions = [ \"*\" ]", fl, ln))
            if any(pp == "console" or pp.startswith("console") for pp in perms):
                out.append(b.f("OIX-013", tag + " has \"console\"", fl, ln))
            broad = [pp for pp in perms if _BROAD_PERMS_RE.match(pp)]
            if broad and "*" not in perms:
                out.append(b.f("OIX-014", tag + ": " + ", ".join(broad[:4]), fl, ln))
        if o["name"] == "root":
            out.append(b.f("OIX-016", tag + " (created by icinga2 api setup)", fl, o["line"]))
    return out

def check_i2_zones(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    accepts = any(i2_bool(o["attrs"].get("accept_config", ("false", 0))[0]) for o in d.of_type("ApiListener"))
    globs = [o for o in d.of_type("Zone") if i2_bool(o["attrs"].get("global", ("false", 0))[0])]
    if accepts and globs:
        out.append(b.f("OIX-020", "global zone(s): " + ", ".join(g["name"] for g in globs[:4]),
                       globs[0]["file"], globs[0]["line"]))
    for o in d.of_type("Endpoint"):
        raw, ln = i2_attr(o, "host")
        h = i2_str(raw) if raw else None
        if h and (h in ("0.0.0.0", "::") or host_is_public(h)):
            out.append(b.f("OIX-021", "Endpoint \"" + o["name"] + "\" host = " + h, o["file"], ln))
    return out

def _cmd_shell_issue(raw: str) -> Optional[str]:
    lit = i2_str(raw)
    if lit is not None:
        if "$" in lit:
            return "string command (run via /bin/sh -c) with macros: " + lit[:60]
        return None
    strs = i2_strings(raw)
    if strs:
        first = os.path.basename(strs[0].strip())
        if first in _SHELLS and "-c" in [x.strip() for x in strs[1:3]] and "$" in raw:
            return first + " -c with macros: " + " ".join(strs)[:60]
    return None

def check_i2_commands(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for o in d.of_type("CheckCommand", "EventCommand", "NotificationCommand"):
        raw, ln = i2_attr(o, "command")
        if raw is None:
            continue
        iss = _cmd_shell_issue(raw)
        tag = o["type"] + " \"" + o["name"] + "\""
        if iss:
            out.append(b.f("OIX-022", tag + ": " + iss, o["file"], ln))
        for sv in i2_strings(raw) + [i2_str(raw) or ""]:
            if any(sv.startswith(t) or (" " + t) in sv for t in _TMP_DIRS):
                out.append(b.f("OIX-023", tag + " → " + sv[:60], o["file"], ln))
                break
    return out

def check_i2_features(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for o in d.objects:
        if o["kind"] != "object":
            continue
        t, fl = o["type"], o["file"]
        tag = t + " \"" + o["name"] + "\""
        if t in _I2_DB_TYPES + _I2_WRITER_TYPES:
            for pk in ("password", "auth_token", "basic_auth"):
                raw, ln = i2_attr(o, pk)
                if raw is None:
                    continue
                val, how = i2_value(d, raw)
                if pk == "basic_auth":
                    m = re.search(r'password\s*=\s*"([^"]*)"', raw)
                    val, how = (m.group(1), "literal") if m else (None, "expr")
                if val is None:
                    continue
                iss = password_issue(val)
                if iss:
                    out.append(b.f("OIX-031", tag + " " + pk + ": " + iss + " (" + mask_secret(val) + ", " + how + ")",
                                   fl, ln))
                if how == "literal":
                    out.append(b.f("OIX-030", tag + " " + pk + " = " + mask_secret(val), fl, ln))
            raw, ln = i2_attr(o, "host")
            host = (i2_str(raw) if raw is not None else None) or _I2_DEFAULT_HOST.get(t, "127.0.0.1")
            if raw is not None and i2_str(raw) is None:
                host = "localhost"   # expression / constant — can't tell, assume local
            remote = not host_is_local(host)
            if t == "IdoPgsqlConnection":
                sraw, sln = i2_attr(o, "ssl_mode")
                sm = (i2_str(sraw) or "") if sraw else ""
                if remote and not sm:
                    out.append(b.f("OIX-032", tag + " → " + host + " (ssl_mode unset)", fl, sln))
                elif remote and sm.lower() in ("disable", "allow", "prefer"):
                    out.append(b.f("OIX-036", tag + " → " + host + " ssl_mode = " + sm, fl, sln))
            elif t in _I2_TLS_ATTR:
                traw, tln = i2_attr(o, _I2_TLS_ATTR[t])
                if remote and not i2_bool(traw):
                    rid = "OIX-032" if t in _I2_DB_TYPES else "OIX-033"
                    out.append(b.f(rid, tag + " → " + host + " (" + _I2_TLS_ATTR[t] + " " +
                                   ("unset" if traw is None else "= " + str(traw)) + ")", fl, tln))
            for ik in ("insecure_noverify", "ssl_insecure_noverify", "tls_insecure_noverify"):
                iraw, iln = i2_attr(o, ik)
                if i2_bool(iraw):
                    out.append(b.f("OIX-034", tag + " " + ik + " = true", fl, iln))
        elif t == "GraphiteWriter":
            raw, ln = i2_attr(o, "host")
            h = i2_str(raw) if raw is not None else "127.0.0.1"
            if h and not host_is_local(h):
                out.append(b.f("OIX-035", tag + " → " + h, fl, ln))
        elif t == "LivestatusListener":
            raw, ln = i2_attr(o, "socket_type")
            if (i2_str(raw) or "").lower() == "tcp":
                braw, _bl = i2_attr(o, "bind_host")
                out.append(b.f("OIX-024", tag + " socket_type = tcp bind_host = " +
                               str(i2_str(braw) if braw else "127.0.0.1"), fl, ln))
        elif t == "ExternalCommandListener":
            out.append(b.f("OIX-025", tag + " enabled", fl, o["line"]))
        elif t == "FileLogger":
            raw, ln = i2_attr(o, "severity")
            if (i2_str(raw) or "").lower() in ("debug", "notice") or o["name"] == "debug-file":
                out.append(b.f("OIX-026", tag + " severity = " + str(i2_str(raw)), fl, ln))
    return out

def check_i2_consts(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, (raw, fl, ln) in d.consts.items():
        val = i2_str(raw)
        if val is None or not _I2_SECRET_CONST_RE.search(name):
            continue
        if name.lower() == "ticketsalt":
            if val.lower() in _TICKET_SALT_DEFAULTS or len(val) < 16:
                out.append(b.f("OIX-004", "const TicketSalt = " + mask_secret(val) + " (" + str(len(val)) + " chars)",
                               fl, ln))
        else:
            iss = password_issue(val)
            if iss:
                out.append(b.f("OIX-031", "const " + name + ": " + iss + " (" + mask_secret(val) + ")", fl, ln))
        p = b.files.get(fl, (None, ""))[0]
        world = p is not None and (file_mode(b.ctx, p) or 0) & stat.S_IROTH
        out.append(b.f("OIX-037", "const " + name + " = " + mask_secret(val) +
                       ("" if world else " (file not world-readable)"), fl, ln,
                       severity=None if world else "info"))
    return out

def _i2_pki_dirs(b: Bundle) -> List[Path]:
    ctx = b.ctx
    out = []
    if p_isdir(ctx, b.base):
        out.append(b.base / "pki")
    out.append(ctx.real("/var/lib/icinga2/certs"))
    return [p for p in out if p_isdir(ctx, p)]

def check_i2_pki(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    ctx = b.ctx
    for dd in _i2_pki_dirs(b):
        for p in list_dir(ctx, dd):
            if p.name.endswith(".key"):
                iss = key_perm_issue(ctx, p)
                if iss:
                    out.append(b.f("OIX-040", iss, ctx.display(p)))
    ca = ctx.real("/var/lib/icinga2/ca/ca.key")
    if p_isfile(ctx, ca):
        iss = key_perm_issue(ctx, ca)
        if iss:
            out.append(b.f("OIX-041", iss, ctx.display(ca)))
        if any(i2_bool(o["attrs"].get("accept_config", ("false", 0))[0]) for o in d.of_type("ApiListener")):
            out.append(b.f("OIX-042", ctx.display(ca) + " on a node with accept_config = true", ctx.display(ca)))
    return out

def check_i2_hygiene(b: Bundle, d: I2Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for msg, fl, ln in d.errors[:10]:
        out.append(b.f("OIX-123", msg, fl, ln))
    known = {"accept_config", "accept_commands", "ticket_salt", "bind_host", "bind_port", "tls_protocolmin",
             "cipher_list", "access_control_allow_origin", "crl_path", "cert_path", "key_path", "ca_path",
             "max_anonymous_clients", "tls_handshake_timeout", "connect_timeout", "environment",
             "access_control_allow_credentials", "access_control_allow_headers", "access_control_allow_methods",
             "http_response_headers"}
    for o in d.of_type("ApiListener"):
        for k, (_r, ln) in o["attrs"].items():
            if k not in known:
                close = [x for x in known if _similar(k, x)]
                if close:
                    out.append(b.f("OIX-124", k + " (did you mean " + close[0] + "?)", o["file"], ln))
    return out

def _similar(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 2:
        return False
    import difflib
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.85

def audit_icinga2(b: Bundle) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    b.ctx = infer_root(b.ctx, b.base, ("etc", "icinga2"))
    d = load_icinga2(b)
    ff: List[Dict[str, Any]] = []
    for fn in (check_i2_listener, check_i2_apiusers, check_i2_zones, check_i2_commands, check_i2_features,
               check_i2_consts, check_i2_pki, check_i2_hygiene):
        _safe_run(ff, lambda fn=fn: fn(b, d), b.display)
    _safe_run(ff, lambda: check_perms(b, None), b.display)
    ls = d.of_type("ApiListener")
    acc = any(i2_bool(o["attrs"].get("accept_config", ("false", 0))[0]) for o in ls)
    feats = sorted({o["type"] for o in d.objects if o["kind"] == "object" and
                    o["type"] not in ("Host", "Service", "Zone", "Endpoint", "ApiUser", "CheckCommand", "User",
                                      "EventCommand", "NotificationCommand", "TimePeriod", "HostGroup",
                                      "ServiceGroup", "UserGroup", "Notification", "Dependency", "ScheduledDowntime")})
    summary = {
        "role": "Icinga 2 " + ("agent/satellite" if acc else ("master" if ls else "node (no API)")),
        "files": len(b.files), "objects": len(d.objects),
        "api_users": ", ".join(o["name"] for o in d.of_type("ApiUser"))[:70] or "-",
        "zones": ", ".join(o["name"] for o in d.of_type("Zone"))[:70] or "-",
        "features": ", ".join(feats)[:80] or "-",
    }
    return ff, summary
