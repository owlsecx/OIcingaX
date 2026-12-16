from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    _rule('OIX-001', 'api', 'medium', 'ApiListener accepts configuration from parent zone', 'CWE-829', 'T1072',
          'accept_config = true lets any endpoint of the parent zone push zones.d configuration (including CheckCommand / '
          'EventCommand objects) that this node will load and execute. A compromised master or satellite becomes code execution on '
          'every child.', 'Set accept_config = false on masters; enable it only on agents/satellites that are really managed by '
          'config sync, and protect the parent zone endpoints.', 'icinga2'),
    _rule('OIX-002', 'api', 'medium', 'ApiListener accepts remote commands', 'CWE-78', 'T1072',
          'accept_commands = true makes this node execute check / event commands requested by the parent zone (command endpoint). '
          'Combined with custom variables this is remote command execution.', 'Disable accept_commands where command-endpoint '
          'execution is not used; restrict CheckCommands and never build shell strings from custom variables.', 'icinga2'),
    _rule('OIX-003', 'secrets', 'high', 'ApiListener ticket_salt is an inline literal', 'CWE-798', 'T1552.001',
          'The ticket salt signs CSR auto-signing tickets. Anyone who learns it can compute a valid ticket for any CN and obtain a '
          'certificate trusted by the whole cluster.', 'Reference the TicketSalt constant (ticket_salt = TicketSalt) defined in a '
          '0640 constants.conf and rotate the salt if it was ever stored in a shared file or repository.', 'icinga2'),
    _rule('OIX-004', 'secrets', 'high', 'TicketSalt is empty, short or a known default', 'CWE-521', 'T1552.001',
          'A guessable or empty TicketSalt allows forging CSR auto-signing tickets and enrolling rogue endpoints into the '
          'monitoring cluster.', 'Generate a random salt (32+ hex chars, e.g. from /dev/urandom), store it in constants.conf with '
          'mode 0640 and restart Icinga 2.', 'icinga2'),
    _rule('OIX-005', 'api', 'low', 'ApiListener listens on all interfaces', 'CWE-1327', 'T1046',
          'bind_host is unset or a wildcard, so the cluster/REST API port 5665 is reachable on every interface.', 'Set bind_host to '
          'the management interface address and firewall 5665 to cluster peers and API consumers only.', 'icinga2'),
    _rule('OIX-006', 'tls', 'high', 'Icinga 2 API allows legacy TLS versions', 'CWE-327', 'T1557',
          'tls_protocolmin permits TLS 1.0 / 1.1 (or SSL), exposing cluster and API traffic to downgrade and known protocol attacks.',
          'Set tls_protocolmin = "TLSv1.2" (or "TLSv1.3").', 'icinga2'),
    _rule('OIX-007', 'tls', 'medium', 'Weak cipher suites in cipher_list', 'CWE-327', 'T1557',
          'The configured cipher list includes NULL / EXPORT / RC4 / DES / 3DES / MD5 / anonymous or non-AEAD suites.',
          'Use a modern AEAD-only list, e.g. '
          'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305.', 'icinga2'),
    _rule('OIX-008', 'api', 'medium', 'REST API CORS allows any origin', 'CWE-942', 'T1189',
          'access_control_allow_origin contains "*" — any web page a logged-in operator visits can issue cross-origin API requests.',
          'List only the exact Icinga Web 2 / dashboard origins, or remove access_control_allow_origin.', 'icinga2'),
    _rule('OIX-009', 'api', 'low', 'Unlimited anonymous TLS clients', 'CWE-770', 'T1499',
          'max_anonymous_clients is very high or unlimited; unauthenticated CSR/ticket clients can exhaust connections.',
          'Keep max_anonymous_clients low (default 1000 or less) and rate-limit 5665 at the firewall.', 'icinga2'),
    _rule('OIX-010', 'tls', 'low', 'No CRL configured for the cluster CA', 'CWE-299', 'T1588.004',
          'ApiListener has no crl_path; a leaked agent certificate cannot be revoked short of re-issuing the CA.', 'Maintain a CRL '
          'for the Icinga CA and set crl_path in the ApiListener.', 'icinga2'),
    _rule('OIX-011', 'apiusers', 'high', 'ApiUser granted all permissions ("*")', 'CWE-269', 'T1078',
          'permissions = [ "*" ] gives the user full control: create/modify/delete objects, run actions and read every object '
          'including custom variables holding credentials.', 'Grant least-privilege permissions such as "objects/query/Host", '
          '"status/query", "actions/acknowledge-problem" with filters per user.', 'icinga2'),
    _rule('OIX-012', 'apiusers', 'critical', 'ApiUser has a weak or default password', 'CWE-521', 'T1110.001',
          'The API user password is empty, short or a well-known default (icinga, root, password ...). The REST API on 5665 accepts '
          'HTTP basic auth from the network.', 'Use long random passwords or client certificate auth (client_cn) and restrict API '
          'exposure.', 'icinga2'),
    _rule('OIX-013', 'apiusers', 'high', 'ApiUser has console permission (DSL eval)', 'CWE-94', 'T1059',
          'The "console" permission allows evaluating arbitrary Icinga DSL expressions through /v1/console, which can read secrets '
          'and, via function calls, influence command execution.', 'Remove "console" from all non-break-glass users.', 'icinga2'),
    _rule('OIX-014', 'apiusers', 'medium', 'ApiUser has broad write/action wildcards', 'CWE-269', 'T1078',
          'Permissions such as "objects/*", "objects/modify/*", "config/modify", "actions/*" or "*/*" without a filter allow '
          'tampering with monitoring and creating command objects.', 'Split users per integration and grant explicit permissions '
          'with filters.', 'icinga2'),
    _rule('OIX-015', 'apiusers', 'low', 'ApiUser password stored in plaintext', 'CWE-256', 'T1552.001',
          'Icinga 2 stores ApiUser passwords in clear text in the configuration.', 'Prefer client_cn certificate authentication for '
          'machine users; otherwise keep api-users.conf at 0640 root:icinga and rotate regularly.', 'icinga2'),
    _rule('OIX-016', 'apiusers', 'low', 'Default "root" ApiUser from api setup still present', 'CWE-1392', 'T1078.001',
          'The ApiUser "root" created by `icinga2 api setup` holds "*" permissions and is a well-known account name targeted by '
          'brute force.', 'Rename / remove the root user and create purpose-specific users.', 'icinga2'),
    _rule('OIX-020', 'zones', 'low', 'Agent accepts config while global zones are synced', 'CWE-829', 'T1072',
          'accept_config is on and a global zone is defined: CheckCommand definitions from the master are deployed to this node '
          'automatically.', 'Keep global-templates minimal and review all commands synced from global zones.', 'icinga2'),
    _rule('OIX-021', 'zones', 'medium', 'Endpoint host is a plaintext public / wildcard address', 'CWE-923', 'T1557',
          'An Endpoint object connects to a host that is a wildcard (0.0.0.0) or a public IP; the cluster port is then exposed '
          'across untrusted networks.', 'Connect cluster endpoints over a private/VPN network and firewall port 5665.', 'icinga2'),
    _rule('OIX-022', 'commands', 'high', 'Command executed through a shell with runtime macros', 'CWE-78', 'T1059.004',
          'A CheckCommand / EventCommand / NotificationCommand runs via a shell (string command or sh -c) and interpolates '
          '$macros$. Custom variables (host names, service vars, notification text) become shell injection.', 'Use array form '
          'command = [ PluginDir + "/check_x" ] with arguments = { } so Icinga passes arguments without a shell.', 'icinga2'),
    _rule('OIX-023', 'commands', 'medium', 'Command or plugin path in a world-writable location', 'CWE-427', 'T1574',
          'A command refers to a binary under /tmp, /var/tmp or /dev/shm which any local user can replace.', 'Install plugins under '
          'root-owned PluginDir / /usr/lib/nagios/plugins.'),
    _rule('OIX-024', 'nagios', 'high', 'Icinga 2 Livestatus listens on TCP', 'CWE-306', 'T1021',
          'The livestatus feature with socket_type = "tcp" provides an unauthenticated query and command interface (COMMAND lines) '
          'to anyone reaching the port.', 'Use socket_type = "unix" with a 0660 socket, or remove the livestatus feature.', 'icinga2'),
    _rule('OIX-025', 'features', 'low', 'Legacy external command pipe enabled', 'CWE-284', 'T1059',
          'The "command" feature (ExternalCommandListener) exposes icinga2.cmd; anyone able to write the pipe can submit commands.',
          'Disable the command feature and use the REST API with scoped ApiUsers.', 'icinga2'),
    _rule('OIX-026', 'features', 'low', 'Debug log feature enabled', 'CWE-532', 'T1005',
          'debuglog writes verbose logs which may contain command lines, custom variables and passwords.', 'Disable debuglog in '
          'production (icinga2 feature disable debuglog).', 'icinga2'),
    _rule('OIX-030', 'secrets', 'medium', 'Database / writer password inline in feature config', 'CWE-260', 'T1552.001',
          'A feature object (IDO, IcingaDB, InfluxDB, Elasticsearch ...) has a literal password.', 'Define the password as a '
          'constant in a 0640 constants.conf (or secrets include) and reference it.', 'icinga2'),
    _rule('OIX-031', 'secrets', 'high', 'Weak or default backend password', 'CWE-521', 'T1110.001',
          'A database / writer / Redis password is empty, short or a well-known default such as "icinga".', 'Set a long random '
          'password in the backend and in the feature configuration.', 'icinga2'),
    _rule('OIX-032', 'features', 'medium', 'Database backend connection without TLS', 'CWE-319', 'T1040',
          'An IDO MySQL / PostgreSQL or IcingaDB connection to a remote host does not enable TLS; credentials and monitoring data '
          'cross the network in clear text.', 'Set enable_ssl = true (IDO MySQL), ssl_mode = "verify-full" (IDO PgSQL) or '
          'enable_tls = true (IcingaDB) with CA verification.', 'icinga2'),
    _rule('OIX-033', 'features', 'medium', 'Metrics writer to remote host without TLS', 'CWE-319', 'T1040',
          'An InfluxDB / Elasticsearch / Gelf / OpenTSDB writer sends data (and credentials) to a remote host over plain TCP/HTTP.',
          'Enable ssl_enable / enable_tls with a CA, or keep the writer on localhost.', 'icinga2'),
    _rule('OIX-034', 'tls', 'medium', 'TLS certificate verification disabled for writer', 'CWE-295', 'T1557',
          'insecure_noverify = true / ssl_insecure_noverify = true disables certificate validation.', 'Remove the option and '
          'configure the CA path (ssl_ca_cert / ca_path).', 'icinga2'),
    _rule('OIX-035', 'features', 'low', 'Graphite writer sends to remote host in clear text', 'CWE-319', 'T1040',
          'The Graphite plaintext protocol has no TLS or authentication; anyone on path can read or inject metrics.',
          'Keep carbon on localhost / a trusted network, or tunnel it.', 'icinga2'),
    _rule('OIX-036', 'features', 'low', 'PostgreSQL IDO ssl_mode allows plaintext', 'CWE-319', 'T1040',
          'ssl_mode "disable", "allow" or "prefer" can fall back to unencrypted connections.', 'Use ssl_mode = "verify-full".', 'icinga2'),
    _rule('OIX-037', 'secrets', 'medium', 'Secret constant defined in constants.conf', 'CWE-260', 'T1552.001',
          'A constant named like a password / secret / token / key is defined in the configuration tree. This is acceptable only if '
          'the file is not world/group-readable beyond the service group.', 'Keep secret constants in a dedicated file with mode '
          '0640 root:icinga, excluded from backups and version control.', 'icinga2'),
    _rule('OIX-040', 'perms', 'high', 'Icinga 2 private key readable by other users', 'CWE-732', 'T1552.004',
          'A *.key under /var/lib/icinga2/certs or /etc/icinga2/pki is group/world readable. Its holder can impersonate the '
          'endpoint in the cluster.', 'chmod 0600 the key, owner = the icinga/nagios service user.', 'icinga2'),
    _rule('OIX-041', 'perms', 'critical', 'Icinga 2 CA private key exposed', 'CWE-732', 'T1552.004',
          'ca.key under /var/lib/icinga2/ca is readable by group/other — anyone can sign certificates trusted by the entire cluster.',
          'chmod 0600 ca.key, chmod 0700 the ca directory, and consider an offline CA.', 'icinga2'),
    _rule('OIX-042', 'perms', 'medium', 'CA private key present on non-master node', 'CWE-320', 'T1552.004',
          'A ca.key exists on a node that accepts config (agent/satellite). The CA key should only live on the config master.',
          'Remove /var/lib/icinga2/ca from agents and satellites.', 'icinga2'),
    _rule('OIX-050', 'secrets', 'low', 'Icinga Web 2 resource password stored in plaintext', 'CWE-256', 'T1552.001',
          'resources.ini stores DB / LDAP passwords in clear text (by design).', 'Keep resources.ini at 0660 root:icingaweb2 and '
          'use dedicated least-privilege DB/LDAP accounts.', 'icingaweb2'),
    _rule('OIX-051', 'secrets', 'high', 'Icinga Web 2 resource uses weak / default password', 'CWE-521', 'T1110.001',
          'A resource or command-transport password is empty, short or a known default.', 'Rotate the account password to a long '
          'random value.', 'icingaweb2'),
    _rule('OIX-052', 'web', 'medium', 'Database resource to remote host without TLS', 'CWE-319', 'T1040',
          'A db resource connects to a non-local host without use_ssl = 1.', 'Set use_ssl = "1" and ssl_ca / ssl_cert in the '
          'resource.', 'icingaweb2'),
    _rule('OIX-053', 'web', 'high', 'LDAP resource without encryption', 'CWE-319', 'T1040',
          'An LDAP resource uses encryption = none (or unset) to a remote host — user passwords are sent to the directory in clear '
          'text during login.', 'Set encryption = "ldaps" or "starttls" with a trusted CA.', 'icingaweb2'),
    _rule('OIX-054', 'web', 'medium', 'Server certificate verification disabled', 'CWE-295', 'T1557',
          'ssl_do_not_verify_server_cert = 1 or insecure = 1 disables certificate validation.', 'Remove the option and configure '
          'ssl_ca.', 'icingaweb2'),
    _rule('OIX-055', 'web', 'medium', 'Role grants all permissions ("*")', 'CWE-269', 'T1078',
          'A role in roles.ini has permissions = "*" (full administrator).', 'Limit "*" to a single break-glass admin group and '
          'grant module permissions explicitly otherwise.', 'icingaweb2'),
    _rule('OIX-056', 'web', 'high', 'Role assigned to every user or group ("*")', 'CWE-284', 'T1078',
          'users = "*" or groups = "*" applies the role to anybody who can authenticate.', 'List concrete users and groups for '
          'every role.', 'icingaweb2'),
    _rule('OIX-057', 'web', 'low', 'Authentication delegated to web server (external)', 'CWE-287', 'T1556',
          'backend = external trusts REMOTE_USER; a misconfigured vhost or proxy header can bypass login.', 'Ensure the web server '
          'enforces auth on every Icinga Web 2 path and strips client REMOTE_USER headers.', 'icingaweb2'),
    _rule('OIX-058', 'web', 'low', 'Stack traces / debug logging enabled', 'CWE-209', 'T1592',
          'show_stacktraces = 1 or log level DEBUG discloses internal paths, queries and parameters.', 'Set show_stacktraces = "0" '
          'and log level = "ERROR" or "WARNING".', 'icingaweb2'),
    _rule('OIX-059', 'web', 'medium', 'Command transport API password weak or over plain HTTP', 'CWE-319', 'T1040',
          'commandtransports.ini uses the Icinga 2 API transport with a weak password or a non-TLS port.', 'Use a dedicated ApiUser '
          'with only actions/* permissions and a long random password.', 'icingaweb2'),
    _rule('OIX-060', 'nagios', 'low', 'External commands enabled', 'CWE-284', 'T1059',
          'check_external_commands = 1 enables the command pipe (nagios.cmd). It is required for the CGI but its permissions decide '
          'who can control monitoring.', 'Keep the rw/ directory 2770 nagios:nagcmd and add only the web server user to nagcmd.', 'nagios'),
    _rule('OIX-061', 'nagios', 'high', 'Command pipe / rw directory writable by others', 'CWE-732', 'T1059',
          'The command_file or its directory is world-writable; any local user can submit external commands (disable checks, fake '
          'results, run event handlers).', 'chmod 2770 the rw directory and 0660 the pipe, owner nagios:nagcmd.', 'nagios'),
    _rule('OIX-062', 'cgi', 'critical', 'Nagios CGI authentication disabled', 'CWE-306', 'T1190',
          'use_authentication = 0 in cgi.cfg lets anyone reaching the CGIs view everything and submit commands.', 'Set '
          'use_authentication = 1 and protect /nagios with HTTP auth.', 'nagios'),
    _rule('OIX-063', 'cgi', 'high', 'CGI authorization granted to every user ("*")', 'CWE-284', 'T1078',
          'authorized_for_* = * grants the right to every authenticated (or default) user.', 'List specific admin users (e.g. '
          'nagiosadmin) for system/command/configuration rights.', 'nagios'),
    _rule('OIX-064', 'cgi', 'high', 'CGI default_user_name set', 'CWE-287', 'T1078',
          'default_user_name gives unauthenticated visitors the rights of that user.', 'Comment out default_user_name.', 'nagios'),
    _rule('OIX-065', 'nagios', 'high', 'Nagios daemon runs as root', 'CWE-250', 'T1068',
          'nagios_user / nagios_group = root: every plugin, event handler and notification runs as root.', 'Run as the unprivileged '
          'nagios user and grant specific sudo rules to plugins if required.', 'nagios'),
    _rule('OIX-066', 'nagios', 'low', 'Environment macros exported to commands', 'CWE-526', 'T1552',
          'enable_environment_macros = 1 exports all macros (including $USERn$ secrets) to every child process environment.',
          'Set enable_environment_macros = 0.', 'nagios'),
    _rule('OIX-067', 'nagios', 'medium', 'illegal_macro_output_chars incomplete', 'CWE-78', 'T1059.004',
          'Shell metacharacters are not stripped from $OUTPUT$ macros used in notification / event commands, allowing injection via '
          'crafted plugin output.', 'Set illegal_macro_output_chars=`~$&|\'"<>', 'nagios'),
    _rule('OIX-068', 'nagios', 'medium', 'Check results / temp files in world-writable /tmp', 'CWE-377', 'T1036',
          'check_result_path or temp_file lies in /tmp, /var/tmp or /dev/shm — local users can inject fake check results or race '
          'the temp files.', 'Use a dedicated directory like /usr/local/nagios/var/spool/checkresults (0750 nagios).', 'nagios'),
    _rule('OIX-069', 'nagios', 'low', 'Nagios debug logging enabled', 'CWE-532', 'T1005',
          'debug_level is non-zero; debug logs include command lines with expanded secrets.', 'Set debug_level=0 in production.', 'nagios'),
    _rule('OIX-070', 'cgi', 'high', 'htpasswd uses plaintext or DES crypt hashes', 'CWE-916', 'T1110.002',
          'Entries are stored in clear text or as 13-char DES crypt (8-char password truncation) — trivial to crack.',
          'Recreate users with htpasswd -B (bcrypt).', 'nagios'),
    _rule('OIX-071', 'cgi', 'medium', 'htpasswd uses MD5 (apr1) or SHA1 hashes', 'CWE-916', 'T1110.002',
          '$apr1$ and {SHA} hashes are fast and GPU-crackable.', 'Recreate users with htpasswd -B -C 12 (bcrypt).', 'nagios'),
    _rule('OIX-072', 'cgi', 'critical', 'htpasswd entry with empty password', 'CWE-258', 'T1078',
          'An htpasswd user has an empty hash field.', 'Remove the entry or set a strong bcrypt password.', 'nagios'),
    _rule('OIX-073', 'secrets', 'high', 'resource.cfg ($USERn$ secrets) readable by others', 'CWE-732', 'T1552.001',
          'resource.cfg commonly stores passwords in $USERn$ macros and must be readable only by Nagios.', 'chmod 0600 resource.cfg '
          '(owner nagios) or 0640 root:nagios.', 'nagios'),
    _rule('OIX-074', 'cgi', 'low', 'Default nagiosadmin account in use', 'CWE-1392', 'T1078.001',
          'The well-known nagiosadmin user is the target of most brute-force attempts.', 'Use named admin accounts; keep '
          'nagiosadmin disabled or with a strong bcrypt password and fail2ban.', 'nagios'),
    _rule('OIX-075', 'nagios', 'low', 'illegal_object_name_chars incomplete', 'CWE-20', 'T1059',
          'Object names may contain shell metacharacters that later flow into commands.', 'Set '
          'illegal_object_name_chars=`~!$%^&*|\'"<>?,()=', 'nagios'),
    _rule('OIX-080', 'nrpe', 'high', 'NRPE accepts command arguments (dont_blame_nrpe=1)', 'CWE-88', 'T1059.004',
          'Clients can pass $ARGn$ values into commands; with weak allowed_hosts or plugins that call a shell this is remote '
          'command execution.', 'Set dont_blame_nrpe=0 and define fixed command[] lines (or use Icinga 2 agents).', 'nrpe'),
    _rule('OIX-081', 'nrpe', 'critical', 'NRPE allows bash command substitution', 'CWE-78', 'T1059.004',
          'allow_bash_command_substitution=1 permits $() and backticks in arguments — direct remote code execution as nrpe_user.',
          'Set allow_bash_command_substitution=0.', 'nrpe'),
    _rule('OIX-082', 'nrpe', 'high', 'NRPE allowed_hosts missing or open to any host', 'CWE-284', 'T1021',
          'allowed_hosts is unset, empty, 0.0.0.0/0 or ::/0 — any host may connect (when not under xinetd only_from).',
          'Set allowed_hosts to the monitoring servers only, e.g. allowed_hosts=127.0.0.1,10.0.0.5.', 'nrpe'),
    _rule('OIX-083', 'nrpe', 'medium', 'NRPE allowed_hosts contains a wide network', 'CWE-284', 'T1021',
          'A CIDR of /16 or wider allows thousands of hosts to query the agent.', 'Narrow allowed_hosts to the poller addresses.', 'nrpe'),
    _rule('OIX-084', 'nrpe', 'high', 'NRPE permits legacy SSL/TLS versions', 'CWE-327', 'T1557',
          'ssl_version allows SSLv2/SSLv3/TLSv1/TLSv1.1.', 'Set ssl_version=TLSv1.2+.', 'nrpe'),
    _rule('OIX-085', 'nrpe', 'high', 'NRPE uses anonymous Diffie-Hellman (ADH)', 'CWE-306', 'T1557',
          'ssl_use_adh=1/2 allows unauthenticated TLS — trivial MITM, no certificate checks.', 'Set ssl_use_adh=0 and configure '
          'ssl_cert_file / ssl_privatekey_file / ssl_cacert_file.', 'nrpe'),
    _rule('OIX-086', 'nrpe', 'medium', 'NRPE does not require client certificates', 'CWE-295', 'T1557',
          'ssl_client_certs=0 — any client passing allowed_hosts is accepted without mutual TLS.', 'Set ssl_client_certs=2 (require '
          '& verify) with ssl_cacert_file.', 'nrpe'),
    _rule('OIX-087', 'nrpe', 'medium', 'NRPE weak ssl_cipher_list', 'CWE-327', 'T1557',
          'The cipher list includes ADH/aNULL/EXPORT/RC4/DES/MD5 suites.', 'Use '
          'ssl_cipher_list=ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4.', 'nrpe'),
    _rule('OIX-088', 'nrpe', 'critical', 'NRPE runs as root', 'CWE-250', 'T1068',
          'nrpe_user / nrpe_group = root — every remote check runs with full privileges.', 'Run as nagios/nrpe and use narrow sudo '
          'rules for plugins that need privileges.', 'nrpe'),
    _rule('OIX-089', 'nrpe', 'high', 'NRPE command uses client-supplied $ARGn$', 'CWE-88', 'T1059.004',
          'A command[] line interpolates $ARGn$ while argument processing is enabled.', 'Hard-code thresholds in command[] lines '
          'and disable dont_blame_nrpe.', 'nrpe'),
    _rule('OIX-090', 'commands', 'medium', 'NRPE/NSClient command invokes a shell, interpreter or sudo', 'CWE-78', 'T1059',
          'A command runs through sh -c, bash, eval, sudo, powershell or cmd — argument or plugin tampering yields arbitrary '
          'execution or privilege escalation.', 'Call plugin binaries directly; restrict sudo to exact plugin paths with NOPASSWD '
          'and no wildcards.'),
    _rule('OIX-091', 'perms', 'critical', 'Plugin / script referenced by a command is writable by others', 'CWE-732', 'T1574.010',
          'A local user can replace the plugin executed by the agent (often as a privileged user).', 'chown root:root and chmod '
          '0755 plugins and their parent directories.'),
    _rule('OIX-092', 'nrpe', 'low', 'NRPE debug logging enabled', 'CWE-532', 'T1005',
          'debug=1 logs commands and arguments.', 'Set debug=0.', 'nrpe'),
    _rule('OIX-093', 'nrpe', 'low', 'NRPE listens on all interfaces', 'CWE-1327', 'T1046',
          'server_address is unset — port 5666 is bound on every interface.', 'Set server_address to the management IP and firewall '
          '5666.', 'nrpe'),
    _rule('OIX-094', 'perms', 'high', 'NRPE include / include_dir location writable by others', 'CWE-732', 'T1543',
          'Included configuration can be rewritten by non-root users to add command[] lines.', 'chown root and chmod 0755/0644 '
          'included directories and files.', 'nrpe'),
    _rule('OIX-095', 'nrpe', 'medium', 'NRPE weak random seed allowed', 'CWE-338', 'T1600',
          'allow_weak_random_seed=1 lets NRPE run without a proper entropy source for TLS.', 'Set allow_weak_random_seed=0.', 'nrpe'),
    _rule('OIX-096', 'nrpe', 'low', 'NRPE command_timeout very large', 'CWE-400', 'T1499',
          'A long command_timeout lets clients tie up agent processes.', 'Keep command_timeout at 60 seconds or less.', 'nrpe'),
    _rule('OIX-097', 'nrpe', 'medium', 'NRPE SSL disabled / no certificate configured', 'CWE-319', 'T1040',
          'No ssl_cert_file / ssl_privatekey_file is configured, so NRPE runs plaintext or ADH-only.', 'Configure server '
          'certificate, private key and CA for NRPE.', 'nrpe'),
    _rule('OIX-100', 'nsclient', 'high', 'NSClient++ allowed hosts missing or wildcard', 'CWE-284', 'T1021',
          'allowed hosts is unset or contains 0.0.0.0/0 / * — any host can query or command the agent.', 'Set allowed hosts = '
          '<monitoring servers> in [/settings/default].', 'nsclient'),
    _rule('OIX-101', 'nsclient', 'high', 'NSClient++ password weak, default or empty', 'CWE-521', 'T1110.001',
          'The agent / web password is empty, short or a default.', 'Set a long random password (nscp settings --generate) and '
          'restrict allowed hosts.', 'nsclient'),
    _rule('OIX-102', 'nsclient', 'low', 'NSClient++ password stored in plaintext ini', 'CWE-256', 'T1552.001',
          'nsclient.ini holds the password in clear text.', 'Restrict ACLs on nsclient.ini to SYSTEM/Administrators.', 'nsclient'),
    _rule('OIX-103', 'nsclient', 'high', 'NSClient++ allows command arguments', 'CWE-88', 'T1059',
          'allow arguments = true lets clients pass arguments into scripts and checks.', 'Set allow arguments = false in NRPE '
          'server and external scripts sections.', 'nsclient'),
    _rule('OIX-104', 'nsclient', 'critical', 'NSClient++ allows nasty characters', 'CWE-78', 'T1059.003',
          'allow nasty characters = true permits | ` & > < \' " \\ [ ] { } in arguments — command injection.', 'Set allow nasty '
          'characters = false.', 'nsclient'),
    _rule('OIX-105', 'nsclient', 'high', 'NSClient++ insecure / non-TLS NRPE mode', 'CWE-319', 'T1557',
          'insecure = true (legacy ADH) or use ssl = false disables proper TLS for NRPE.', 'Set insecure = false, use ssl = true, '
          'verify mode = peer-cert with a CA.', 'nsclient'),
    _rule('OIX-106', 'nsclient', 'medium', 'NSClient++ web server module enabled', 'CWE-1327', 'T1190',
          'WEBServer = enabled exposes a management UI/REST API (8443) able to run queries and change settings.', 'Disable '
          'WEBServer unless needed; restrict allowed hosts and use strong credentials.', 'nsclient'),
    _rule('OIX-107', 'nsclient', 'medium', 'NSClient++ TLS certificate verification disabled', 'CWE-295', 'T1557',
          'verify mode = none accepts any peer certificate.', 'Set verify mode = peer-cert and ca = <path to CA>.', 'nsclient'),
    _rule('OIX-110', 'perms', 'critical', 'Configuration file world-writable', 'CWE-732', 'T1543',
          'Any local user can modify the monitoring configuration and inject commands executed by the daemon.', 'chmod o-w the '
          'file; owner root (or the service user), mode 0640/0644.'),
    _rule('OIX-111', 'perms', 'low', 'Configuration file group-writable', 'CWE-732', 'T1543',
          'Members of the owning group can modify the configuration.', 'chmod g-w unless the group is the dedicated admin group.'),
    _rule('OIX-112', 'perms', 'high', 'File containing secrets is world-readable', 'CWE-732', 'T1552.001',
          'A file holding passwords, ticket salts or keys can be read by every local user.', 'chmod 0640 (owner root, group = '
          'service group) or 0600.'),
    _rule('OIX-113', 'perms', 'high', 'Configuration directory world-writable', 'CWE-732', 'T1543',
          'Anyone can add or replace configuration files in this directory (e.g. new *.conf includes).', 'chmod 0755 (or 0750) and '
          'owner root.'),
    _rule('OIX-114', 'perms', 'high', 'TLS private key readable by others', 'CWE-732', 'T1552.004',
          'A private key configured for NRPE / Icinga / writers is group- or world-readable.', 'chmod 0600 the key, owner = service '
          'user.'),
    _rule('OIX-115', 'perms', 'low', 'Configuration owned by an unexpected account', 'CWE-282', 'T1222.002',
          'The file owner is neither root nor a known monitoring service account; that account can rewrite it.', 'chown '
          'root:<service-group> the configuration.'),
    _rule('OIX-116', 'perms', 'medium', 'Configuration owned by the unprivileged daemon user and writable', 'CWE-732', 'T1543',
          'The daemon user owns a file it executes from (NRPE / Nagios); a compromised plugin can persist by rewriting the '
          'configuration.', 'chown root and keep the file read-only for the service user.'),
    _rule('OIX-120', 'parser', 'info', 'Target summary', '', '',
          'Informational summary of the parsed configuration.', '—'),
    _rule('OIX-121', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an exception and was skipped.', 'Please report the evidence.'),
    _rule('OIX-122', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OIX-123', 'parser', 'low', 'Unbalanced braces / unparsable statements', 'CWE-1286', 'T1562.001',
          'The Icinga 2 parser found unbalanced braces or statements it could not understand; some checks may have been skipped.',
          'Run icinga2 daemon -C on the host to validate the configuration.'),
    _rule('OIX-124', 'parser', 'low', 'Unknown / misspelled security option', 'CWE-1286', 'T1562.001',
          'An option name is close to a security-relevant setting but not exactly it; the intended hardening is silently not '
          'applied.', 'Correct the option name.'),
    _rule('OIX-125', 'nrpe', 'pass', 'NRPE argument processing disabled', '', '',
          'dont_blame_nrpe=0 and bash substitution disabled.', '—', 'nrpe'),
    _rule('OIX-126', 'tls', 'pass', 'Icinga 2 API enforces TLS 1.2+', '', '',
          'tls_protocolmin is TLSv1.2 or newer.', '—', 'icinga2'),
    _rule('OIX-127', 'cgi', 'pass', 'Nagios CGI authentication enabled', '', '',
          'use_authentication=1 and no wildcard grants.', '—', 'nagios'),
    _rule('OIX-128', 'web', 'pass', 'Icinga Web 2 roles scoped', '', '',
          'No role applies to every user or group.', '—', 'icingaweb2'),
    _rule('OIX-129', 'nsclient', 'pass', 'NSClient++ arguments & nasty characters disabled', '', '',
          'Argument passing is off.', '—', 'nsclient'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
