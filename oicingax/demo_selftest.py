from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .discovery import discover
from .exports import EXPORTERS
from .finding_model import PRODUCTS
from .hardened_templates import HARDENED_TEMPLATES
from .knowledge_base import mask_secret
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "s3cr3tsalt", "Infl0x-Sup3r-Long-Pass", "D1rector-Very-Long-Passw0rd!", "Long-Enough-Random-Pass-9",
    "Very-Long-Web-Passw0rd-123", "R3source-Us3r3-Passw0rd", "plainpass-nagios", "B1ndPw-Plain-Ldap-77",
]

_DEMO_WEAK: Dict[str, Tuple[str, int]] = {
    "etc/icinga2/icinga2.conf": ("""include "constants.conf"
include "zones.conf"
include "features-enabled/*.conf"
include_recursive "conf.d"
""", 0o644),
    "etc/icinga2/constants.conf": ("""const PluginDir = "/usr/lib/nagios/plugins"
const TicketSalt = "salt"
const IdoPassword = "icinga"
""", 0o644),
    "etc/icinga2/zones.conf": ("""object Endpoint "master1" { host = "45.33.10.20" }
object Zone "master" { endpoints = [ "master1" ] }
object Zone "global-templates" { global = true }
""", 0o666),
    "etc/icinga2/features-available/api.conf": ("""// OIcingaX demo — deliberately insecure ApiListener
object ApiListener "api" {
  accept_config = true
  accept_commands = true
  ticket_salt = "s3cr3tsalt"
  bind_host = "0.0.0.0"
  tls_protocolmin = "TLSv1.1"
  tls_protocol_min = "TLSv1.2"   /* typo — ignored by Icinga */
  cipher_list = "ALL:RC4-SHA:DES-CBC3-SHA"
  access_control_allow_origin = [ "*" ]
  max_anonymous_clients = -1
}
""", 0o644),
    "etc/icinga2/features-enabled/backends.conf": ("""object IdoMysqlConnection "ido-mysql" {
  host = "db.example.com"
  user = "icinga"
  password = "icinga"
  database = "icinga"
  enable_ssl = false
}
object IcingaDB "icingadb" { host = "redis.example.com"; port = 6380; password = "redis" }
object FileLogger "debug-file" { severity = "debug"; path = LogDir + "/debug.log" }
object ExternalCommandListener "command" { }
object LivestatusListener "livestatus" { socket_type = "tcp"; bind_host = "0.0.0.0"; bind_port = "6558" }
object GraphiteWriter "graphite" { host = "graphite.example.com"
  port = 2003 }
object InfluxdbWriter "influxdb" {
  host = "metrics.example.com"
  port = 8086
  username = "icinga"
  password = "Infl0x-Sup3r-Long-Pass"
  ssl_enable = false
  ssl_insecure_noverify = true
}
object IdoPgsqlConnection "ido-pgsql" { host = "10.1.2.3"; password = IdoPassword; ssl_mode = "prefer" }
""", 0o644),
    "etc/icinga2/conf.d/api-users.conf": ("""object ApiUser "root" { password = "icinga"; permissions = [ "*" ] }
object ApiUser "director" { password = "D1rector-Very-Long-Passw0rd!"
  permissions = [ "objects/modify/*", "console", "status/query" ] }
""", 0o644),
    "etc/icinga2/conf.d/commands.conf": ("""object CheckCommand "remote-shell" {
  command = [ "/bin/sh", "-c", "/usr/lib/nagios/plugins/check_x -H $host.vars.target$" ]
}
object EventCommand "restart" { command = "/tmp/restart.sh $service.name$" }
""", 0o664),
    "etc/icinga2/conf.d/broken.conf": ("""object Host "half-written" {
  address = "192.0.2.1"
""", 0o644),
    "var/lib/icinga2/certs/node.key": ("DEMO PRIVATE KEY PLACEHOLDER\n", 0o644),
    "var/lib/icinga2/ca/ca.key": ("DEMO CA KEY PLACEHOLDER\n", 0o644),
    # Icinga Web 2
    "etc/icingaweb2/resources.ini": ("""[icingaweb_db]
type = "db"
db = "mysql"
host = "db.example.com"
dbname = "icingaweb2"
username = "icingaweb2"
password = "icingaweb2"
use_ssl = "0"
ssl_do_not_verify_server_cert = "1"

[ldap_ad]
type = "ldap"
hostname = "ldap.example.com"
port = "389"
encryption = "none"
bind_dn = "cn=admin,dc=example,dc=com"
bind_pw = "B1ndPw-Plain-Ldap-77"

[ido]
type = "db"
host = "localhost"
password = "Long-Enough-Random-Pass-9"
""", 0o644),
    "etc/icingaweb2/authentication.ini": ("""[autologin]
backend = "external"
""", 0o644),
    "etc/icingaweb2/roles.ini": ("""[Administrators]
users = "*"
permissions = "*"
""", 0o644),
    "etc/icingaweb2/config.ini": ("""[global]
show_stacktraces = "1"

[logging]
log = "file"
level = "DEBUG"
""", 0o644),
    "etc/icingaweb2/modules/monitoring/commandtransports.ini": ("""[icinga2]
transport = "api"
host = "127.0.0.1"
port = "5665"
username = "root"
password = "icinga"
""", 0o644),
    # Nagios Core
    "etc/nagios/nagios.cfg": ("""log_file=/var/log/nagios/nagios.log
resource_file=/etc/nagios/resource.cfg
nagios_user=root
nagios_group=nagios
check_external_commands=1
command_file=/usr/local/nagios/var/rw/nagios.cmd
check_result_path=/tmp/checkresults
temp_path=/tmp
enable_environment_macros=1
illegal_macro_output_chars=`~$
debug_level=-1
""", 0o644),
    "etc/nagios/cgi.cfg": ("""main_config_file=/etc/nagios/nagios.cfg
use_authentication=0
authorized_for_system_commands=*
authorized_for_all_host_commands=nagiosadmin
default_user_name=guest
""", 0o644),
    "etc/nagios/resource.cfg": ("""$USER1$=/usr/lib/nagios/plugins
$USER3$=R3source-Us3r3-Passw0rd
""", 0o644),
    "etc/nagios/htpasswd.users": ("""nagiosadmin:plainpass-nagios
bob:$apr1$abcdefgh$0123456789abcdefABCDEF
carl:abJnggxhB/yWI
eve:
""", 0o644),
    "usr/local/nagios/var/rw/nagios.cmd": ("", 0o666),
    # NRPE
    "etc/nagios/nrpe.cfg": ("""# OIcingaX demo — deliberately insecure NRPE
server_port=5666
nrpe_user=root
nrpe_group=nagios
allowed_hosts=127.0.0.1,10.0.0.0/8
dont_blame_nrpe=1
allow_bash_command_substitution=1
allow_weak_random_seed=1
debug=1
command_timeout=3600
ssl_version=SSLv3+
ssl_use_adh=1
ssl_client_certs=0
ssl_cipher_list=ALL:!MD5:@STRENGTH
include_dir=/etc/nagios/nrpe.d
command[check_disk]=/usr/lib/nagios/plugins/check_disk -w $ARG1$ -c $ARG2$
command[run]=/bin/bash -c "$ARG1$"
command[tmp]=/tmp/check_tmp.sh
command[evil]=/opt/plugins/check_evil
""", 0o644),
    "etc/nagios/nrpe.d/extra.cfg": ("""command[check_users]=/usr/lib/nagios/plugins/check_users -w 5 -c 10
""", 0o644),
    "opt/plugins/check_evil": ("#!/bin/sh\necho OK\n", 0o777),
    "usr/local/nagios/etc/nrpe.cfg": ("""# second NRPE: allowed_hosts missing, key world-readable
server_address=0.0.0.0
nrpe_user=nagios
ssl_cert_file=/usr/local/nagios/etc/nrpe.pem
ssl_privatekey_file=/usr/local/nagios/etc/nrpe.key
ssl_client_certs=2
command[check_load]=/usr/lib/nagios/plugins/check_load -w 5 -c 10
""", 0o644),
    "usr/local/nagios/etc/nrpe.key": ("DEMO PRIVATE KEY PLACEHOLDER\n", 0o644),
    # NSClient++
    "opt/nsclient/nsclient.ini": ("""[/modules]
CheckExternalScripts = enabled
NRPEServer = enabled
WEBServer = enabled

[/settings/default]
allowed hosts = *
password = nscp

[/settings/NRPE/server]
allow arguments = true
allow nasty characters = true
insecure = true
use ssl = false
verify mode = none

[/settings/WEB/server]
password = Very-Long-Web-Passw0rd-123

[/settings/external scripts/scripts]
ps = cmd /c powershell -ExecutionPolicy Bypass -File c:\\scripts\\x.ps1
""", 0o644),
}

_DEMO_LINKS: Dict[str, str] = {
    "etc/icinga2/features-enabled/api.conf": "/etc/icinga2/features-available/api.conf",
}

_DEMO_DIRMODES: Dict[str, int] = {
    "etc/icinga2/features-enabled": 0o777, "usr/local/nagios/var/rw": 0o777, "etc/nagios/nrpe.d": 0o777,
    "opt/plugins": 0o755,
}

_DEMO_EXPECT: Dict[str, List[str]] = {k: ["OIX-" + x for x in v.split()] for k, v in {
    "icinga2": "001 002 003 004 005 006 007 008 009 010 011 012 013 014 015 016 020 021 022 023 024 025 026 030 031 "
               "032 033 034 035 036 037 040 041 042 110 111 112 113 115 123 124",
    "icingaweb2": "050 051 052 053 054 055 056 057 058 059 112",
    "nagios": "060 061 062 063 064 065 066 067 068 069 070 071 072 073 074 075",
    "nrpe": "023 080 081 082 083 084 085 086 087 088 089 090 091 092 093 094 095 096 097 114",
    "nsclient": "090 100 101 102 103 104 105 106 107",
}.items()}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {"icinga2": ["OIX-126"], "icingaweb2": ["OIX-128"], "nagios": ["OIX-127"],
                                            "nrpe": ["OIX-125"], "nsclient": ["OIX-129"]}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Tuple[Path, Path, List[str]]:
    w, h = tmp / "weak", tmp / "hard"
    uid = os.getuid()
    _demo_write(w / "etc/passwd", "deploy:x:" + str(uid) + ":" + str(uid) + "::/home/deploy:/bin/sh\n", 0o644)
    _demo_write(h / "etc/passwd", "root:x:" + str(uid) + ":0::/root:/bin/sh\n", 0o644)
    for rel, (txt, mode) in _DEMO_WEAK.items():
        _demo_write(w / rel, txt, mode)
    for rel, target in _DEMO_LINKS.items():
        (w / rel).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, w / rel)
    for rel, mode in _DEMO_DIRMODES.items():
        os.chmod(w / rel, mode)
    # hardened tree: the shipped templates with fresh random secrets
    fresh = {"@SALT@": os.urandom(20).hex()}
    for i in range(1, 6):
        fresh["@PW" + str(i) + "@"] = "Demo-" + os.urandom(12).hex()
    for k, files in HARDENED_TEMPLATES.items():
        for rel, txt in files:
            for a, bb in fresh.items():
                txt = txt.replace(a, bb)
            secret = any(x in rel for x in ("constants", "resources", "resource.cfg", "htpasswd", "nsclient"))
            _demo_write(h / rel, txt, 0o640 if secret else 0o644)
    fe = h / "etc/icinga2/features-enabled"
    fe.mkdir(parents=True, exist_ok=True)
    for n in ("api.conf", "ido-mysql.conf", "mainlog.conf"):
        os.symlink("/etc/icinga2/features-available/" + n, fe / n)
    for rel in ("var/lib/icinga2/certs/master1.example.org.key", "etc/nagios/ssl/nrpe.key"):
        _demo_write(h / rel, "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    _demo_write(h / "var/lib/icinga2/ca/ca.key", "DEMO CA KEY PLACEHOLDER\n", 0o600)
    (h / "usr/local/nagios/var/rw").mkdir(parents=True, exist_ok=True)
    os.chmod(h / "usr/local/nagios/var/rw", 0o2770)
    _demo_write(h / "usr/local/nagios/var/rw/nagios.cmd", "", 0o660)
    os.chmod(h / "usr/local/nagios/etc/resource.cfg", 0o600)
    return w, h, list(fresh.values())

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oicingax-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        w, h, fresh = _demo_build(tmp)
        _DEMO_SECRETS.extend(fresh)
        cw, ch = Ctx(str(w)), Ctx(str(h))
        res_w = audit_targets(discover(cw.root or w, cw), cw)
        res_h = audit_targets(discover(ch.root or h, ch), ch)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        total = 0
        for product, exp in _DEMO_EXPECT.items():
            section("weak " + PRODUCTS[product])
            reps = [r for r in res_w["reports"] if r["kind"] == product]
            if not reps:
                err("no " + product + " target discovered"); missed.append("discover-" + product)
                continue
            got = {f["rule"] for r in reps for f in r["findings"]}
            for rid in exp:
                total += 1
                if rid in got:
                    ok(rid + "  detected — " + RULES[rid]["title"])
                else:
                    err(rid + "  MISSED   — " + RULES[rid]["title"]); missed.append(product + ":" + rid)
            worst = [r["score"]["grade"] for r in reps]
            if not any(g in ("E", "F") for g in worst):
                err(product + " weak graded " + ",".join(worst) + " (expected E/F)"); missed.append("grade-" + product)
        section("hardened set")
        kinds = {r["kind"] for r in res_h["reports"]}
        for product in PRODUCTS:
            if product not in kinds:
                err("hardened " + product + " not discovered"); missed.append("hard-discover-" + product)
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(10) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ", " + str(r["score"]["score"]) + "/100)")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        ov_w, ov_h = res_w["overall"], res_h["overall"]
        info("weak overall " + str(ov_w["score"]) + "/100 " + ov_w["grade"] + "  ·  hardened overall " +
             str(ov_h["score"]) + "/100 " + ov_h["grade"])
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(total) + " expected detections present, hardened sets clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
