# Auto-Ban and honeypot folder

[Français](../fr/auto-ban.md) · [Back to README](../../README.md)

SmallGuard refuses a request; Fail2ban can ban the IP that keeps trying. The **Auto-Ban** tab gives you the files to copy and the commands to check them. It writes nothing to `/etc/fail2ban` and enables nothing.

| Jail | Reads | Counts | Threshold | Ban |
|---|---|---|---|---|
| `smallguard8g` | `blocked.log` | Signatures with no known false positive: files, injections, scanners | 5 in 2 min | 15 min |
| `smallguard8g-login` | Apache domain logs | Failed WordPress and PrestaShop logins | 6 in 5 min | 30 min |
| `smallguard8g-paranoid` | Apache domain logs | Every 403, except ordinary WordPress ones | 5 in 10 min | 1 h |
| `smallguard8g-trap` | `blocked.log` | Honeypot folder and known webshells | 1 | 24 h |

All four jails come with `enabled = false`, are IPv4 only, and close ports 80 and 443 only, through the HestiaCP firewall.

## Before enabling

1. Put **your own public IP** in `ignoreip`.
2. Check that the logged IPs are your visitors'. Behind Cloudflare or another proxy, `mod_remoteip` must be configured, otherwise the proxy gets banned.
3. Run `fail2ban-regex` on a real log (step 7 of the guide) and read the matching lines.
4. Enable one jail at a time. The paranoid jail is the broadest, so the most likely to ban a legitimate visitor.

## Honeypot folder

The `honeypot` option refuses `/admin-backup/` (`SG-TRAP`). Nothing links to it: only a bot digging through `robots.txt` goes there.

1. Tick *Dossier piège* on the domain.
2. Add to the site's `robots.txt`, under `User-agent: *`: `Disallow: /admin-backup/`. Without that line a search engine could enter it and be banned.
3. Never create that folder.

A request triggered by another site's page does not count: a hidden image cannot get a visitor banned.

The `smallguard8g-trap` jail was checked with Fail2ban's own filter, not yet on a live HestiaCP server.

## Unbanning

**Bannissements** (bans) tab, IP card, *Débannir partout*. Or as root:

```bash
/usr/local/hestia/bin/v-smallguard8g unban 203.0.113.7
```

The ipset lists are never modified.
