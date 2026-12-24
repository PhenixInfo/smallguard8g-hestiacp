# Guide

[English](../en/guide.md) · [Retour au README](../../README.fr.md)

## Options

Un seul jeu de réglages pour tous les domaines : les règles WordPress et PrestaShop visent des chemins propres à ces CMS et ne gênent pas les autres sites.

| Option | Effet | Défaut |
|---|---|---|
| `data_leak` | Refuse les fichiers sensibles et cachés, sauf `.well-known` | oui |
| `sg_core` | Scanners, sondes d'autres plateformes, portes dérobées connues, wrappers `php://` | oui |
| `sg_injections` | Injections dans les paramètres, le chemin, le User-Agent, le Referer et les cookies | oui |
| `cms` | WordPress et PrestaShop, à la racine comme en sous-dossier | oui |
| `nosniff`, `referrer_policy` | En-têtes de sécurité, sans doublon avec ceux du site | oui |
| `hide_powered_by` | Retire la version PHP des réponses | oui |
| `indexes`, `trace` | Pas de listing de dossier, pas de TRACE ni TRACK | oui |
| `wp_internal_php` | Refuse l'accès direct aux fichiers PHP de `wp-includes` | non |
| `apache_decode` | Rejoue les signatures 8G sur les paramètres décodés | non |
| `honeypot` | Dossier piège `/admin-backup/`, voir [Auto-Ban](auto-ban.md) | non |
| `empty_ua` | Refuse les requêtes sans User-Agent | non |
| `ai_bots` | Refuse les robots IA d'entraînement et de collecte | non |
| `ai_search` | Refuse la recherche et les assistants IA | non |
| `block_pma` | Ferme phpMyAdmin et phpPgAdmin sur ce domaine | non |
| `host_strict` | N'accepte que le domaine et ses alias HestiaCP | non |
| `xframe`, `permissions_policy` | En-têtes facultatifs | non |
| `static_cache` | Cache navigateur d'un an sur les fichiers statiques servis par Apache | non |

À savoir avant de changer une option :

- **`cms`** bloque XML-RPC, utilisé par Jetpack, et l'installateur WordPress. La couper le temps d'une installation.
- **`empty_ua`** : certains webhooks et sondes de supervision n'envoient pas de User-Agent.
- **`ai_search`** retire le site des réponses de ChatGPT, Claude, Perplexity et Le Chat.
- **`block_pma`** : ne pas l'activer sur le domaine qui sert le panneau, son bouton phpMyAdmin l'utilise. Depuis HestiaCP 1.10.11 et derrière nginx, le refus est aussi écrit côté nginx et n'apparaît pas dans *Activité*.
- **`wp_internal_php`** : à vérifier sur un WordPress Multisite.

Quatre signatures 8G sont désactivées par défaut pour leurs faux positifs : `8G-UA-003`, `8G-RH-001`, `8G-QS-019` et `8G-QS-039`. `SG-LFI` et `SG-RCE` reprennent la partie utile des deux dernières.

## Exceptions

Une exception vise **une règle, une méthode et un chemin exact** :

```text
8G-UA-002|GET|/monitoring/health
8G-QS-007|GET|/wc-api/callback
```

- Le plus simple : *Activité*, clic sur la requête bloquée, *Préparer une exception*.
- 24 exceptions au plus par domaine, chemin de 180 caractères au plus. Ni expression régulière, ni paramètres, ni `/` seul.
- Les autres règles restent actives sur ce chemin.

## Ligne de commande

La commande se trouve dans `/usr/local/hestia/bin/`, hors du chemin de `sudo` : l'appeler par son chemin complet.

```bash
CLI=/usr/local/hestia/bin/v-smallguard8g

sudo $CLI status                                  # état du moteur
sudo $CLI domains                                 # domaines et réglages
sudo $CLI enable admin exemple.fr                 # réglages par défaut
sudo $CLI enable admin exemple.fr --with ai_bots --without cms
sudo $CLI enable admin exemple.fr --except '8G-UA-002|GET|/monitoring/health'
sudo $CLI enable admin exemple.fr --skip-rule 8G-QS-040
sudo $CLI disable admin exemple.fr
sudo $CLI diagnose admin exemple.fr               # inclusions Apache, mod_remoteip

sudo $CLI reapply --list                          # domaines à régénérer
sudo $CLI reapply                                 # les régénère, réglages conservés
sudo $CLI reapply --all                           # tous les domaines protégés

sudo $CLI logs --domain exemple.fr --limit 30
sudo $CLI stats --hours 24 --domain exemple.fr
sudo $CLI bans --hours 168
sudo $CLI lookup 203.0.113.7                      # tout sur une IP
sudo $CLI unban 203.0.113.7                       # Fail2ban puis pare-feu HestiaCP
```

`enable` part toujours des réglages par défaut : une option, une signature ou une exception qui n'est pas répétée est perdue. Pour changer un seul réglage, passer par le panneau.

`reapply` contrôle et recharge Apache une seule fois pour tous les domaines. Si Apache refuse le lot, chaque domaine est repris seul : ceux qui sont en défaut gardent leur configuration et sont signalés. Une configuration HTTP différente de la configuration HTTPS, ou antérieure à la version 0.4.32, reste à enregistrer depuis le panneau.

## Dépannage

| Constat | Que faire |
|---|---|
| « À réenregistrer » sur un domaine | `reapply`, ou ouvrir le domaine et enregistrer |
| *Activité* vide alors que des requêtes sont refusées | Les fichiers statiques et phpMyAdmin peuvent être servis ou refusés par nginx, avant Apache |
| Toutes les IP sont celles du serveur ou d'un proxy | Vérifier `mod_remoteip` avec `diagnose` ; derrière un CDN, déclarer ses adresses |
| « Le VirtualHost Apache ne charge pas les extensions apache2.conf_* » | Le modèle Apache personnalisé du domaine n'a pas la ligne `IncludeOptional` des modèles HestiaCP |
| Apache refuse la configuration | Rien n'est changé ; le message d'Apache est affiché et l'ancienne configuration reste en place |
