from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES  (also used as the hardened demo set)
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, List[Tuple[str, str]]] = {
    "icinga2": [
        ("etc/icinga2/constants.conf", """/* OIcingaX hardened baseline — constants.conf  (chmod 0640 root:icinga) */
const PluginDir = "/usr/lib/nagios/plugins"
const ManubulonPluginDir = "/usr/lib/nagios/plugins"
const NodeName = "master1.example.org"
const ZoneName = "master"
const TicketSalt = "@SALT@"        // 32+ random hex chars, never committed to VCS
const IdoPassword = "@PW1@"
"""),
        ("etc/icinga2/icinga2.conf", """/* OIcingaX hardened baseline — icinga2.conf */
include "constants.conf"
include "zones.conf"
include <itl>
include <plugins>
include "features-enabled/*.conf"
include_recursive "conf.d"
"""),
        ("etc/icinga2/zones.conf", """object Endpoint "master1.example.org" { host = "10.0.0.10" }
object Zone "master" { endpoints = [ "master1.example.org" ] }
object Zone "global-templates" { global = true }
"""),
        ("etc/icinga2/features-available/api.conf", """/* OIcingaX hardened baseline — ApiListener on a config master */
object ApiListener "api" {
  accept_config   = false
  accept_commands = false
  ticket_salt     = TicketSalt
  bind_host       = "10.0.0.10"
  bind_port       = 5665
  tls_protocolmin = "TLSv1.2"
  cipher_list     = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305"
  crl_path        = "/var/lib/icinga2/certs/ca.crl"
  max_anonymous_clients = 100
  access_control_allow_origin = [ "https://icingaweb.example.org" ]
}
"""),
        ("etc/icinga2/features-available/ido-mysql.conf", """object IdoMysqlConnection "ido-mysql" {
  host     = "localhost"
  user     = "icinga2"
  password = IdoPassword
  database = "icinga2"
}
"""),
        ("etc/icinga2/features-available/mainlog.conf", """object FileLogger "main-log" {
  severity = "information"
  path = LogDir + "/icinga2.log"
}
"""),
        ("etc/icinga2/conf.d/api-users.conf", """/* certificate-authenticated, least-privilege API users — no "*" */
object ApiUser "icingaweb2" {
  client_cn = "icingaweb.example.org"
  permissions = [ "status/query", "objects/query/*", "actions/acknowledge-problem",
                  "actions/schedule-downtime", "actions/remove-downtime" ]
}
object ApiUser "dashboard" {
  client_cn = "dashboard.example.org"
  permissions = [ { permission = "objects/query/Host" filter = {{ host.vars.team == "web" }} } ]
}
"""),
        ("etc/icinga2/conf.d/commands.conf", """object CheckCommand "my-disk" {
  command = [ PluginDir + "/check_disk" ]
  arguments = {
    "-w" = "$disk_wfree$"
    "-c" = "$disk_cfree$"
  }
}
"""),
    ],
    "icingaweb2": [
        ("etc/icingaweb2/resources.ini", """; OIcingaX hardened baseline — resources.ini (chmod 0660 root:icingaweb2)
[icingaweb_db]
type = "db"
db = "mysql"
host = "localhost"
dbname = "icingaweb2"
username = "icingaweb2"
password = "@PW2@"
charset = "utf8mb4"

[ldap_ad]
type = "ldap"
hostname = "dc1.example.org"
port = "636"
encryption = "ldaps"
root_dn = "DC=example,DC=org"
bind_dn = "CN=svc-icingaweb,OU=Service,DC=example,DC=org"
bind_pw = "@PW3@"
"""),
        ("etc/icingaweb2/authentication.ini", """[icingaweb2]
backend = "db"
resource = "icingaweb_db"
"""),
        ("etc/icingaweb2/roles.ini", """[Operators]
groups = "icinga-operators"
permissions = "module/monitoring, monitoring/command/acknowledge-problem, monitoring/command/downtime/*"

[Viewers]
groups = "icinga-viewers"
permissions = "module/monitoring"
monitoring/filter/objects = "hostgroup_name=linux-servers"
"""),
        ("etc/icingaweb2/config.ini", """[global]
show_stacktraces = "0"
config_backend = "db"
config_resource = "icingaweb_db"

[logging]
log = "syslog"
level = "ERROR"
"""),
    ],
    "nagios": [
        ("usr/local/nagios/etc/nagios.cfg", """# OIcingaX hardened baseline — nagios.cfg (excerpt)
log_file=/usr/local/nagios/var/nagios.log
cfg_dir=/usr/local/nagios/etc/objects
resource_file=/usr/local/nagios/etc/resource.cfg
nagios_user=nagios
nagios_group=nagios
check_external_commands=1
command_file=/usr/local/nagios/var/rw/nagios.cmd
check_result_path=/usr/local/nagios/var/spool/checkresults
temp_file=/usr/local/nagios/var/nagios.tmp
temp_path=/usr/local/nagios/var/tmp
enable_environment_macros=0
illegal_object_name_chars=`~!$%^&*|'"<>?,()=
illegal_macro_output_chars=`~$&|'"<>
debug_level=0
"""),
        ("usr/local/nagios/etc/cgi.cfg", """# OIcingaX hardened baseline — cgi.cfg
main_config_file=/usr/local/nagios/etc/nagios.cfg
use_authentication=1
use_ssl_authentication=0
authorized_for_system_information=opsadmin
authorized_for_configuration_information=opsadmin
authorized_for_system_commands=opsadmin
authorized_for_all_services=opsadmin,viewer
authorized_for_all_hosts=opsadmin,viewer
authorized_for_all_service_commands=opsadmin
authorized_for_all_host_commands=opsadmin
authorized_for_read_only=viewer
"""),
        ("usr/local/nagios/etc/resource.cfg", """$USER1$=/usr/local/nagios/libexec
$USER3$=@PW4@
"""),
        ("usr/local/nagios/etc/htpasswd.users", """opsadmin:$2y$12$8l5hYbCq0vV3Q0bJm7j2XeJfY9wq0w7m6Jt1oZ7J8vYp0b3o6d1mW
viewer:$2y$12$1Q2w3E4r5T6y7U8i9O0pA.uF9q3cJmB1yG5hR6tK7lL8zX9cV0bN2
"""),
    ],
    "nrpe": [
        ("etc/nagios/nrpe.cfg", """# OIcingaX hardened baseline — nrpe.cfg (NRPE 4.x)
log_facility=daemon
debug=0
pid_file=/run/nagios/nrpe.pid
server_port=5666
server_address=10.0.0.20
listen_queue_size=5
nrpe_user=nagios
nrpe_group=nagios
allowed_hosts=127.0.0.1,::1,10.0.0.5
dont_blame_nrpe=0
allow_bash_command_substitution=0
allow_weak_random_seed=0
command_timeout=60
connection_timeout=300
ssl_version=TLSv1.2+
ssl_use_adh=0
ssl_cipher_list=ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4
ssl_cacert_file=/etc/nagios/ssl/ca.pem
ssl_cert_file=/etc/nagios/ssl/nrpe.pem
ssl_privatekey_file=/etc/nagios/ssl/nrpe.key
ssl_client_certs=2
ssl_logging=0x00
command[check_load]=/usr/lib/nagios/plugins/check_load -r -w 1.5,1.2,1.0 -c 3.0,2.5,2.0
command[check_root]=/usr/lib/nagios/plugins/check_disk -w 20% -c 10% -p /
command[check_procs]=/usr/lib/nagios/plugins/check_procs -w 250 -c 400
"""),
    ],
    "nsclient": [
        ("opt/nsclient/nsclient.ini", """; OIcingaX hardened baseline — nsclient.ini (NSClient++ 0.5+)
[/modules]
CheckSystem = enabled
CheckDisk = enabled
NRPEServer = enabled
CheckExternalScripts = disabled
WEBServer = disabled

[/settings/default]
allowed hosts = 10.0.0.5
password = @PW5@
timeout = 30

[/settings/NRPE/server]
allow arguments = false
allow nasty characters = false
insecure = false
use ssl = true
verify mode = peer-cert
ca = ${certificate-path}/ca.pem
certificate = ${certificate-path}/nrpe.pem
certificate key = ${certificate-path}/nrpe.key
"""),
    ],
}

def template_text(which: str) -> str:
    keys = [which] if which in HARDENED_TEMPLATES else list(HARDENED_TEMPLATES)
    out = []
    for k in keys:
        for rel, txt in HARDENED_TEMPLATES[k]:
            out.append("# ───── " + PRODUCTS[k] + " — /" + rel + " ─────")
            t = txt.replace("@SALT@", "<32+ random hex chars>")
            for i in range(1, 6):
                t = t.replace("@PW" + str(i) + "@", "<long random password>")
            out.append(t)
    return "\n".join(out)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OIX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + ("Icinga 2 / Nagios / NRPE / NSClient++" if r["product"] == "all"
                               else PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
