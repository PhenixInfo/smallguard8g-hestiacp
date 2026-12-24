# Guide

[Français](../fr/guide.md) · [Back to README](../../README.md)

## Options

All domains share the same set of options: the WordPress and PrestaShop rules target paths specific to those applications and do not affect other sites.

| Option | Effect | Default |
|---|---|---|
| `data_leak` | Refuses sensitive and hidden files, except `.well-known` | on |
| `sg_core` | Scanners, probes for other platforms, known webshells, `php://` wrappers | on |
| `sg_injections` | Injections in parameters, path, User-Agent, Referer and cookies | on |
| `cms` | WordPress and PrestaShop, at the root or in a sub-folder | on |
| `nosniff`, `referrer_policy` | Security headers, never duplicated when the site sets them | on |
| `hide_powered_by` | Removes the PHP version from responses | on |
| `indexes`, `trace` | No directory listing, no TRACE or TRACK | on |
| `wp_internal_php` | Refuses direct access to the PHP files in `wp-includes` | off |
| `apache_decode` | Replays the 8G signatures on decoded parameters | off |
| `honeypot` | Decoy folder `/admin-backup/`, see [Auto-Ban](auto-ban.md) | off |
| `empty_ua` | Refuses requests without a User-Agent | off |
| `ai_bots` | Refuses AI training and collection crawlers | off |
| `ai_search` | Refuses AI search and assistants | off |
| `block_pma` | Closes phpMyAdmin and phpPgAdmin on this domain | off |
| `host_strict` | Accepts only the domain and its HestiaCP aliases | off |
| `xframe`, `permissions_policy` | Optional headers | off |
| `static_cache` | One-year browser cache on static files served by Apache | off |

Before changing an option:

- **`cms`** blocks XML-RPC, which Jetpack uses, and the WordPress installer. Turn it off while installing a site.
- **`empty_ua`**: some webhooks and monitoring probes send no User-Agent.
- **`ai_search`** removes the site from the answers of ChatGPT, Claude, Perplexity and Le Chat.
- **`block_pma`**: do not enable it on the domain that serves the panel, whose phpMyAdmin button needs it. Since HestiaCP 1.10.11, behind nginx, the refusal is also written on the nginx side and does not appear in *Activity*.
- **`wp_internal_php`**: check it first on a WordPress Multisite.

Four 8G signatures are off by default because of false positives: `8G-UA-003`, `8G-RH-001`, `8G-QS-019` and `8G-QS-039`. `SG-LFI` and `SG-RCE` cover the useful part of the last two.

## Exceptions

An exception covers **one rule, one method and one exact path**:

```text
8G-UA-002|GET|/monitoring/health
8G-QS-007|GET|/wc-api/callback
```

- Easiest way: *Activity*, click the blocked request, *Préparer une exception*.
- At most 24 exceptions per domain, paths up to 180 characters. No regular expression, no parameters, no bare `/`.
- All other rules stay active on that path.

## Command line

The command lives in `/usr/local/hestia/bin/`, outside the path used by `sudo`: call it by its full path.

```bash
CLI=/usr/local/hestia/bin/v-smallguard8g

sudo $CLI status                                  # engine state
sudo $CLI domains                                 # domains and settings
sudo $CLI enable admin example.com                # default settings
sudo $CLI enable admin example.com --with ai_bots --without cms
sudo $CLI enable admin example.com --except '8G-UA-002|GET|/monitoring/health'
sudo $CLI enable admin example.com --skip-rule 8G-QS-040
sudo $CLI disable admin example.com
sudo $CLI diagnose admin example.com              # Apache includes, mod_remoteip

sudo $CLI reapply --list                          # domains to regenerate
sudo $CLI reapply                                 # regenerate them, settings kept
sudo $CLI reapply --all                           # every protected domain

sudo $CLI logs --domain example.com --limit 30
sudo $CLI stats --hours 24 --domain example.com
sudo $CLI bans --hours 168
sudo $CLI lookup 203.0.113.7                      # everything about an IP
sudo $CLI unban 203.0.113.7                       # Fail2ban, then the HestiaCP firewall
```

`enable` always starts from the default settings: any option, signature or exception you do not repeat is lost. To change a single setting, use the panel.

`reapply` checks and reloads Apache once for all domains. If Apache refuses the batch, each domain is retried alone: the faulty ones keep their configuration and are reported. A domain whose HTTP and HTTPS configurations differ, or saved before version 0.4.32, has to be saved from the panel.

## Troubleshooting

| Symptom | What to do |
|---|---|
| A domain is “à réenregistrer” (to be saved again) | `reapply`, or open the domain and save |
| *Activity* is empty although requests are refused | Static files and phpMyAdmin may be served or refused by nginx, before Apache |
| Every IP is the server's or a proxy's | Check `mod_remoteip` with `diagnose`; behind a CDN, declare its addresses |
| “Le VirtualHost Apache ne charge pas les extensions apache2.conf_*” | The domain's custom Apache template lacks the `IncludeOptional` line of the HestiaCP templates |
| Apache refuses the configuration | Nothing is changed; Apache's message is shown and the previous configuration stays in place |
