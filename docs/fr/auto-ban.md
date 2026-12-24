# Auto-Ban et dossier piège

[English](../en/auto-ban.md) · [Retour au README](../../README.fr.md)

SmallGuard refuse une requête ; Fail2ban peut bannir l'IP qui insiste. L'onglet **Auto-Ban** fournit les fichiers à copier et les commandes de contrôle. Il n'écrit rien dans `/etc/fail2ban` et n'active rien.

| Jail | Lit | Compte | Seuil | Ban |
|---|---|---|---|---|
| `smallguard8g` | `blocked.log` | Les signatures sans faux positif connu : fichiers, injections, scanners | 5 en 2 min | 15 min |
| `smallguard8g-login` | Journaux Apache des domaines | Échecs de connexion WordPress et PrestaShop | 6 en 5 min | 30 min |
| `smallguard8g-paranoid` | Journaux Apache des domaines | Tous les 403, hors 403 ordinaires de WordPress | 5 en 10 min | 1 h |
| `smallguard8g-trap` | `blocked.log` | Dossier piège et portes dérobées connues | 1 | 24 h |

Les quatre jails sont livrées avec `enabled = false`, en IPv4 seulement, et ne ferment que les ports 80 et 443 à travers le pare-feu HestiaCP.

## Avant d'activer

1. Mettre **son IP publique d'administration** dans `ignoreip`.
2. Vérifier que les IP du journal sont celles des visiteurs. Derrière Cloudflare ou un autre proxy, `mod_remoteip` doit être réglé, sinon c'est le proxy qui sera banni.
3. Lancer `fail2ban-regex` sur un vrai journal (étape 7 du guide) et lire les lignes retenues.
4. Activer une jail à la fois. La jail paranoïaque est la plus large, donc la plus exposée aux faux positifs.

## Dossier piège

L'option `honeypot` refuse `/admin-backup/` (`SG-TRAP`). Aucun lien n'y mène : seul un robot qui fouille `robots.txt` y va.

1. Cocher *Dossier piège* sur le domaine.
2. Ajouter au `robots.txt` du site, sous `User-agent: *` : `Disallow: /admin-backup/`. Sans cette ligne, un moteur de recherche pourrait y entrer et être banni.
3. Ne jamais créer ce dossier.

Une requête provoquée par la page d'un autre site n'est pas comptée : une image cachée ne peut pas faire bannir un visiteur.

La jail `smallguard8g-trap` a été vérifiée avec le filtre de Fail2ban, pas encore sur un serveur HestiaCP en service.

## Débannir

Onglet **Bannissements**, fiche de l'IP, *Débannir partout*. Ou en root :

```bash
/usr/local/hestia/bin/v-smallguard8g unban 203.0.113.7
```

Les listes ipset ne sont jamais modifiées.
