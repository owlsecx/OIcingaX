# OIcingaX — Offline Icinga / Nagios Monitoring Stack Config Auditor
# Audits a monitoring stack off disk and read-only: Icinga 2 (DSL
# subset) and Icinga Web 2, Nagios Core (nagios.cfg / cgi.cfg /
# resource.cfg / htpasswd), NRPE (nrpe.cfg + includes) and NSClient++
# (nsclient.ini). Parses each format, builds a per-target bundle, and
# checks API/command exposure, authentication (htpasswd strength,
# anonymous), TLS, allowed_hosts / bind, command injection via
# arguments, resource-file secrets and file permissions — mapping each
# finding to CWE and MITRE ATT&CK with a score, an A–F grade, hardened
# templates and TXT / MD / JSON / CSV / SARIF export. Standard library
# only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
