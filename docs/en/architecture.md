# Architecture

[Français](../fr/architecture.md) · [Back to README](../../README.md)

## Path of a request

```mermaid
flowchart LR
  V[Visitor] --> N[Nginx]
  N -->|static files| V
  N --> A[Apache]
  A --> S{SmallGuard rules}
  S -->|403| L[blocked.log]
  S -->|accepted| P[PHP]
  L --> J[Activity and Fail2ban]
```

The Python engine is never on the path of a request. It generates one `mod_rewrite` rule file per domain; Apache does the rest.

## Installed files

SmallGuard does not modify any HestiaCP file.

| Purpose | Location |
|---|---|
| Rules of a domain | `/home/<user>/conf/web/<domain>/apache2.conf_smallguard8g` and `apache2.ssl.conf_smallguard8g`: the custom include provided by HestiaCP, kept by `v-rebuild-web-domains` and by updates |
| phpMyAdmin refusal in nginx (optional) | `nginx.conf_smallguard8g` and `nginx.ssl.conf_smallguard8g`, in the same folder |
| Engine | `/usr/local/lib/smallguard8g/`: Python, standard library only |
| Command | `/usr/local/hestia/bin/v-smallguard8g` |
| Panel pages | `/usr/local/hestia/web/plugins/smallguard8g/` |
| Menu and shields | `/usr/local/hestia/web/js/custom_scripts/smallguard8g.php`, HestiaCP's `custom_scripts` hook |
| Log | `/var/log/smallguard8g/blocked.log`, 30-day rotation |

HestiaCP has no official plugin mechanism: `web/plugins/` is a folder of SmallGuard's own.

## Sources

| File | Content |
|---|---|
| `app/sg8g.py` | SmallGuard rules, generation, logs, bans, command line |
| `app/8g.rules` | 8G Firewall v1.5, unmodified, hash checked at installation |
| `panel/index.php` | Access control, actions, data loading |
| `panel/view.php` and the other pages | Display |
| `panel/menu.php`, `menu.js` | Menu entry and shields on the Web page |
| `tools/rules_doc.py` | Generates `docs/rules.md` |

## Order of the rules

1. Traps (`SG-WEBSHELL`, `SG-TRAP`), so that the trap jail sees them before any other rule answers.
2. 8G signatures, by group. A pre-filter skips a whole group when none of its signatures match.
3. Sensitive files, CMS, bots, server.
4. Firewall Rules by SmallGuard, on parameters decoded by Apache's `unescape()`.

A request without parameters skips every rule about them in a single test.

## Writing a configuration without breaking Apache

1. Exclusive lock: one change at a time.
2. The account and domain are checked with HestiaCP; symbolic links and files not written by SmallGuard are refused.
3. Files are written to a temporary name, then renamed.
4. `apache2ctl configtest`, plus `nginx -t` when an nginx file changes, then a single reload.
5. On any refusal the previous files are restored.

## Security model

- The panel is reserved for the HestiaCP administrator, outside “login as” mode. It uses HestiaCP's session and CSRF token.
- It calls the command through HestiaCP's `sudo` rule, with `escapeshellarg`. The engine validates every argument again: the panel is not a trust boundary.
- Python runs in isolated mode (`-I`): no `PYTHONPATH`, no modules from the current folder.
- The log never contains the full request, cookies or POST body: only the text that triggered the rule and the User-Agent.
- If a backup is restored on a server without SmallGuard, the include stays valid; logging is simply skipped.

## Log format

```text
SG8G|date|domain|ip|rule|-|-|method|path|status|"matched text"|"User-Agent"
```
