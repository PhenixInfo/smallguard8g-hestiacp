# SmallGuard 8G for HestiaCP

**A lightweight, per-domain Apache firewall for [HestiaCP](https://hestiacp.com), managed from the panel.**

It combines the [8G Firewall v1.5](https://perishablepress.com/8g-firewall/) by Jeff Starr with the *Firewall Rules by SmallGuard* written by Phenix Info: 175 rules, applied by Apache itself. No PHP on each request, no database, no extra daemon.

[Français](README.fr.md) · [Documentation](#documentation) · [Changelog](CHANGELOG.md) (French) · GPL-3.0-or-later · Version 0.4.49

![Protection tab, dark theme](docs/screenshots/protection-dark.png)

[Activity](docs/screenshots/activity-dark.png) · [Bans](docs/screenshots/bans-dark.png) · [Light theme](docs/screenshots/protection-light.png) · [Information](docs/screenshots/info-light.png)

> The panel and its messages are in French. Translations are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Features

- **Per-domain protection**, enabled from *Plugins → SmallGuard 8G* or from the shield next to each domain in *Web*.
- **Injections**: SQL, XSS, system commands, PHP code, file inclusion, SSTI, SSRF and CRLF, on parameters decoded the way PHP reads them, and also in the path, User-Agent, Referer and cookies.
- **Sensitive files**: `.env`, `.git` and every hidden file except `.well-known`, backups, database dumps, keys, logs.
- **WordPress and PrestaShop**: XML-RPC, user enumeration, PHP in uploads, installers, internal folders, and the 2026 entry points visible in the URL.
- **Scanners, AI crawlers, honeypot folder, phpMyAdmin refusal, security headers, browser cache**: one switch each.
- **Activity**: what was blocked, where, by which rule, with the matching text highlighted.
- **Bans**: iptables, ipset lists and Fail2ban in one view, IP lookup and one-click unban.
- **Auto-Ban guide**: four optional Fail2ban jails, disabled by default.
- **Safe changes**: every change is validated with `apache2ctl configtest` and rolled back if Apache refuses it.

The full list is in [docs/rules.md](docs/rules.md).

## What it does not do

- **Request bodies (POST, JSON, XML) are not inspected.** An SQL injection sent in a form goes through. Add ModSecurity with the OWASP CRS if you need that: both can run together.
- Files served directly by Nginx are not filtered, nor is the HestiaCP panel itself (port 8083).
- It does not replace updates of PHP, WordPress, PrestaShop and their plugins.

## Requirements

- HestiaCP with **Apache** (Nginx + Apache, or Apache alone). Nginx with PHP-FPM only is not supported.
- Apache 2.4.34 or newer with `mod_rewrite`; `mod_headers` for the header options.
- Python 3.9 or newer, shipped by every distribution HestiaCP supports.
- Root access over SSH.

Developed against HestiaCP 1.10.11.

## Installation

```bash
git clone https://github.com/PhenixInfo/smallguard8g-hestiacp.git smallguard8g
cd smallguard8g
sudo bash install.sh
```

The installer checks every file against `SHA256SUMS`, the hash of the official 8G rules, the PHP and Python syntax and the Apache version. **It does not enable any domain**: open *Plugins → SmallGuard 8G*, pick a domain, switch *Protection* on and save. Try it on one site first.

### Updating

```bash
git pull
sudo bash install.sh
sudo /usr/local/hestia/bin/v-smallguard8g reapply
```

`reapply` regenerates the domains saved by an older version and keeps their options, disabled signatures and exceptions. Add `--list` to see them without changing anything.

### Uninstalling

`sudo bash uninstall.sh` removes the rules from every domain, then the plugin files. Logs in `/var/log/smallguard8g/` are kept.

## If a legitimate request is blocked

Open *Activity*, click the request, then *Préparer une exception* (prepare an exception). An exception covers one rule, one method and one exact path; everything else stays protected. Then [report the false positive](CONTRIBUTING.md) so that it can be fixed for everyone.

One case is known: `8G-QS-040`, active by default, refuses some searches with an apostrophe followed by *set*, *alter*, *cast* or *script* (16 of 40 French test searches). Disable it on the domains concerned.

## Measurements

Local test bench, v0.4.23, 223 attack requests and 156 legitimate ones:

| Variant | Attacks blocked | Legitimate blocked | Added latency, with parameters |
|---|---|---|---|
| No protection | 2 | 0 | — |
| **SmallGuard, default** | **217** | **0** | **0.35 ms** |
| ModSecurity + OWASP CRS 3.3.5, PL1 | 138 | 7 | 1.52 ms |

The corpus was built while writing SmallGuard, so it favours SmallGuard. On the OWASP CRS project's own tests, SmallGuard refuses 522 of 938. Method, limits and other figures: [docs/en/benchmarks.md](docs/en/benchmarks.md).

## Documentation

| | English | Français |
|---|---|---|
| Options, exceptions, command line, troubleshooting | [Guide](docs/en/guide.md) | [Guide](docs/fr/guide.md) |
| Fail2ban jails and honeypot | [Auto-Ban](docs/en/auto-ban.md) | [Auto-Ban](docs/fr/auto-ban.md) |
| How it works, files, security model | [Architecture](docs/en/architecture.md) | [Architecture](docs/fr/architecture.md) |
| Detection, false positives, speed | [Benchmarks](docs/en/benchmarks.md) | [Mesures](docs/fr/benchmarks.md) |
| The 175 rules | [Rules](docs/rules.md) | [Règles](docs/rules.md) |

## Contributing and security

- Bugs and false positives: [CONTRIBUTING.md](CONTRIBUTING.md).
- Vulnerabilities and bypasses: privately, see [SECURITY.md](SECURITY.md).

## License and credits

[GNU GPL v3.0 or later](LICENSE). 8G Firewall and the Ultimate AI Block List are by Jeff Starr / [Perishable Press](https://perishablepress.com/), included with their credit lines; `app/8g.rules` is unmodified. SmallGuard rules, engine and panel by [Phenix Info](https://www.phenixinfo.fr/). Details in [LICENCE-ET-CREDITS.md](LICENCE-ET-CREDITS.md). This is an independent project, not affiliated with HestiaCP.
