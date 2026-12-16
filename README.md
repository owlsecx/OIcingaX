<h1 align="center">🦉 OIcingaX</h1>

<p align="center"><b>Offline Icinga / Nagios Monitoring-Stack Configuration Auditor</b><br/>
Icinga 2 · Icinga Web 2 · Nagios Core · NRPE · NSClient++ · API/auth · TLS · command injection</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OIcingaX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only monitoring systems you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OIcingaX audits a monitoring stack from its configuration on disk, strictly
read-only. It parses and checks Icinga 2 (a DSL subset) and Icinga Web 2, Nagios
Core (`nagios.cfg`, `cgi.cfg`, `resource.cfg`, `htpasswd`), NRPE (`nrpe.cfg` with
`include` / `include_dir`) and NSClient++ (`nsclient.ini`). For each it builds a
per-target bundle and checks API / command exposure, authentication (htpasswd
strength, anonymous / disabled auth), TLS, `allowed_hosts` / bind address,
command injection via arguments (`dont_blame_nrpe`, `$ARG$`), resource-file
secrets and file permissions. Findings map to a CWE and a MITRE ATT&CK technique,
are scored into an A–F grade, and export as TXT / Markdown / JSON / CSV / SARIF,
with hardened templates included.

## 💭 Why I built this

Monitoring agents are a soft underbelly: NRPE with `dont_blame_nrpe` and
`$ARG$` is remote code execution, an Icinga API that accepts commands is a
foothold, and `cgi.cfg` with auth disabled hands over the web UI. Each component
has its own config language, so I wanted one offline tool that speaks all of
them, catches the RCE-grade settings, and produces a benchmarked report plus the
hardened config.

## ✨ Features

- **Icinga 2** (DSL subset) — ApiListener `accept_config` / `accept_commands`, bind
- **Icinga Web 2** — auth, DB resource secrets, TLS
- **Nagios Core** — `nagios.cfg` / `cgi.cfg` / `resource.cfg` / `htpasswd`,
  external commands, authentication
- **NRPE** — `allowed_hosts`, `dont_blame_nrpe`, `$ARG$` injection, SSL/TLS, includes
- **NSClient++** — `nsclient.ini` listeners, password, allowed hosts
- **Parsers** — Icinga 2 DSL, INI, Nagios `key=value`, htpasswd
- Per-target **bundle** model, generic **permission / ownership** checks
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware, symlink-safe discovery
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue (`--list-rules` / `--explain`)
- **Self-test** (`--demo`), interactive TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OIcingaX.git
cd OIcingaX
pip install .          # installs the `OIcingaX` command
# or: python3 -m oicingax
```

## 🚀 Usage

```bash
OIcingaX                                         # interactive menu
OIcingaX --demo                                  # insecure sample stack
OIcingaX --nrpe /etc/nagios/nrpe.cfg             # audit an NRPE config
OIcingaX --icinga /etc/icinga2/icinga2.conf      # audit Icinga 2
OIcingaX --nagios /etc/nagios/nagios.cfg         # audit Nagios Core
OIcingaX --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
OIcingaX --template | --explain OIX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`oicingax/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `parsers`, `bundle`, `perm_checks`, the product
auditors (`icinga2`, `icingaweb2`, `nagios_core`, `nrpe`, `nsclient`),
`discovery`, `audit_helpers`, `scoring`, `rendering`, `exports`, `save_clipboard`,
`hardened_templates`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
