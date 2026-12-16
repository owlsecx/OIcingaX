from __future__ import annotations

from typing import Any, List, Optional, Set, Tuple
import ipaddress
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


_DEFAULT_PASSWORDS: Set[str] = set("""
icinga icinga2 icingaweb icingaweb2 icingaadmin icinga-ido icinga_ido icingadb ido director nagios nagiosadmin
nagios123 nrpe nsclient nscp admin administrator root toor password passw0rd p@ssw0rd changeme change_me secret
123456 12345678 1234567890 qwerty letmein monitoring monitor test test123 guest default demo influxdb grafana
elastic changeit welcome welcome1 icinga123 admin123 root123 secret123 supersecret
""".split())

_TICKET_SALT_DEFAULTS: Set[str] = {"", "ticketsalt", "salt", "changeme", "icinga", "secret", "123456"}

_SHELLS: Set[str] = {"sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "busybox"}
_INTERPRETERS: Set[str] = _SHELLS | {"python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
                                     "eval", "sudo", "doas", "su", "pkexec", "env", "awk", "xargs",
                                     "powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe", "wscript",
                                     "cscript"}

_TMP_DIRS: Tuple[str, ...] = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")

_KNOWN_OWNERS: Set[str] = {"root", "icinga", "nagios", "nrpe", "nagcmd", "icingaweb2", "icingadb", "www-data",
                           "apache", "nginx", "httpd", "_icinga", "icinga2", "wwwrun", "nsclient"}

_SECRET_LINE_RE = re.compile(
    r"(?i)(password|passwd|bind_pw|ticket_?salt|secret|token|api_?key|auth_token)\s*[=:]\s*['\"]?[^'\"\s{}]{1,}")

_I2_SECRET_LINE_RE = re.compile(
    r"(?i)(password|ticket_?salt|secret|token|api_?key|auth_token|bind_pw)\s*=\s*\"[^\"]+\"")

_WEAK_CIPHER_TOKEN_RE = re.compile(
    r"(NULL|EXPORT|EXP-|ANON|ADH|AECDH|RC4|RC2|(^|[-_:])DES([-_:]|$)|DES-CBC|3DES|DES-CBC3|MD5|IDEA|SEED|PSK|"
    r"^ALL$|^DEFAULT$|^LOW$|^MEDIUM$|^SSLV3$|^SSLV2$)", re.I)

_I2_SECRET_CONST_RE = re.compile(r"(?i)(pass|secret|token|salt|apikey|api_key|privkey)")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def password_issue(pw: Optional[str]) -> Optional[str]:
    """Return a reason string when a password is weak, else None."""
    if pw is None:
        return None
    p = str(pw)
    if p == "":
        return "empty password"
    if p.lower() in _DEFAULT_PASSWORDS:
        return "well-known default password"
    if len(p) < int(CONFIG.get("min_password_length", 12)):
        return "short password (" + str(len(p)) + " chars)"
    if len(set(p)) <= 3:
        return "low-variety password"
    return None

def tls_min_weak(v: Any) -> bool:
    s = str(v or "").strip().strip('"').lower().replace("_", "").replace(" ", "")
    if not s:
        return False
    if s.startswith("ssl"):
        return True
    return s in ("tlsv1", "tlsv1.0", "tlsv1.1", "tls1", "tls1.0", "tls1.1", "tlsv1+", "tlsv1.1+", "tls1+",
                 "tls1.1+", "tlsv10", "tlsv11", "1.0", "1.1")

def weak_cipher_tokens(v: Any) -> List[str]:
    out = []
    for tok in re.split(r"[:,\s]+", str(v or "")):
        t = tok.strip().strip('"')
        if not t or t[0] in "!-":
            continue
        t2 = t.lstrip("+")
        if _WEAK_CIPHER_TOKEN_RE.search(t2):
            out.append(t2)
    return out

def host_is_local(h: Any) -> bool:
    s = str(h or "").strip().strip('"').strip("[]").lower()
    if s in ("", "localhost", "localhost.localdomain", "ip6-localhost", "::1"):
        return True
    if s.startswith("/") or s.startswith("unix:"):
        return True
    try:
        return ipaddress.ip_address(s).is_loopback
    except ValueError:
        return False

def host_is_public(h: Any) -> bool:
    s = str(h or "").strip().strip('"').strip("[]")
    try:
        return ipaddress.ip_address(s).is_global
    except ValueError:
        return False

def tb(v: Any) -> Optional[bool]:
    """Truthiness of config values in the formats used by Nagios/NRPE/INI/Icinga."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().strip('"').strip("'").lower()
    if s in ("1", "true", "yes", "on", "enabled", "enable"):
        return True
    if s in ("0", "false", "no", "off", "disabled", "disable", ""):
        return False
    return None
