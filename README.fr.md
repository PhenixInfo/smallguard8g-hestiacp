# SmallGuard 8G pour HestiaCP

**Un pare-feu Apache léger, par domaine, pour [HestiaCP](https://hestiacp.com), piloté depuis le panneau.**

Il réunit le [8G Firewall v1.5](https://perishablepress.com/8g-firewall/) de Jeff Starr et les *Firewall Rules by SmallGuard* de Phenix Info : 175 règles, appliquées par Apache lui-même. Aucun PHP à chaque requête, aucune base de données, aucun service ajouté.

[English](README.md) · [Documentation](#documentation) · [Historique](CHANGELOG.md) · GPL-3.0-or-later · Version 0.4.49

![Onglet Protection, thème sombre](docs/screenshots/protection-dark.png)

[Activité](docs/screenshots/activity-dark.png) · [Bannissements](docs/screenshots/bans-dark.png) · [Thème clair](docs/screenshots/protection-light.png) · [Informations](docs/screenshots/info-light.png)

## Fonctions

- **Protection par domaine**, activée depuis *Plugins → SmallGuard 8G* ou par le bouclier affiché à côté de chaque domaine dans *Web*.
- **Injections** : SQL, XSS, commandes système, code PHP, inclusion de fichiers, SSTI, SSRF et CRLF, sur les paramètres décodés comme PHP les lit, et aussi dans le chemin, le User-Agent, le Referer et les cookies.
- **Fichiers sensibles** : `.env`, `.git` et tout fichier caché sauf `.well-known`, sauvegardes, exports de bases, clés, journaux.
- **WordPress et PrestaShop** : XML-RPC, énumération des comptes, PHP dans les uploads, installateurs, dossiers internes, et les points d'entrée de 2026 visibles dans l'URL.
- **Scanners, robots IA, dossier piège, blocage de phpMyAdmin, en-têtes de sécurité, cache navigateur** : un interrupteur chacun.
- **Activité** : ce qui a été bloqué, où, par quelle règle, avec le texte en cause surligné.
- **Bannissements** : iptables, listes ipset et Fail2ban réunis, fiche par IP et débannissement en un clic.
- **Guide Auto-Ban** : quatre jails Fail2ban facultatives, désactivées par défaut.
- **Modifications sûres** : chaque changement est validé par `apache2ctl configtest`, et annulé si Apache le refuse.

La liste complète est dans [docs/rules.md](docs/rules.md).

## Ce qu'il ne fait pas

- **Le corps des requêtes (POST, JSON, XML) n'est pas inspecté.** Une injection SQL envoyée par un formulaire passe. Pour la couvrir, ajouter ModSecurity et les règles OWASP CRS : les deux fonctionnent ensemble.
- Les fichiers servis directement par Nginx ne sont pas filtrés, ni le panneau HestiaCP lui-même (port 8083).
- Il ne remplace pas les mises à jour de PHP, de WordPress, de PrestaShop et de leurs extensions.

## Prérequis

- HestiaCP avec **Apache** (Nginx + Apache, ou Apache seul). Nginx avec PHP-FPM seul n'est pas pris en charge.
- Apache 2.4.34 ou plus récent avec `mod_rewrite` ; `mod_headers` pour les options d'en-têtes.
- Python 3.9 ou plus récent, présent sur toutes les distributions prises en charge par HestiaCP.
- Un accès root en SSH.

Développé pour HestiaCP 1.10.11.

## Installation

```bash
git clone https://github.com/PhenixInfo/smallguard8g-hestiacp.git smallguard8g
cd smallguard8g
sudo bash install.sh
```

L'installateur contrôle chaque fichier avec `SHA256SUMS`, l'empreinte des règles 8G officielles, les syntaxes PHP et Python et la version d'Apache. **Il n'active aucun domaine** : ouvrir *Plugins → SmallGuard 8G*, choisir un domaine, activer *Protection* et enregistrer. Commencer par un seul site.

### Mise à jour

```bash
git pull
sudo bash install.sh
sudo /usr/local/hestia/bin/v-smallguard8g reapply
```

`reapply` régénère les domaines enregistrés par une version antérieure, en gardant leurs options, signatures désactivées et exceptions. Avec `--list`, la commande les énumère sans rien changer.

### Désinstallation

`sudo bash uninstall.sh` retire les règles de tous les domaines, puis les fichiers du plugin. Les journaux de `/var/log/smallguard8g/` sont conservés.

## Si une requête légitime est bloquée

Dans *Activité*, cliquer sur la requête puis sur *Préparer une exception*. Une exception vise une règle, une méthode et un chemin exact ; tout le reste demeure protégé. Ensuite, [signaler le faux positif](CONTRIBUTING.md) pour qu'il soit corrigé pour tous.

Un cas est connu : `8G-QS-040`, active par défaut, refuse des recherches où une apostrophe précède « set », « alter », « cast » ou « script » (16 recherches françaises sur 40 au banc, dont « offre d'alternance »). La désactiver sur les domaines concernés.

## Mesures

Banc local, v0.4.23, 223 requêtes d'attaque et 156 légitimes :

| Variante | Attaques bloquées | Légitimes bloquées | Latence ajoutée, avec paramètres |
|---|---|---|---|
| Sans protection | 2 | 0 | — |
| **SmallGuard, par défaut** | **217** | **0** | **0,35 ms** |
| ModSecurity + OWASP CRS 3.3.5, PL1 | 138 | 7 | 1,52 ms |

Le corpus a été construit en écrivant SmallGuard et lui est donc favorable. Sur les essais du projet OWASP CRS lui-même, SmallGuard en refuse 522 sur 938. Méthode, limites et autres chiffres : [docs/fr/benchmarks.md](docs/fr/benchmarks.md).

## Documentation

- [Guide](docs/fr/guide.md) : options, exceptions, ligne de commande, dépannage
- [Auto-Ban](docs/fr/auto-ban.md) : jails Fail2ban et dossier piège
- [Architecture](docs/fr/architecture.md) : fonctionnement, fichiers, modèle de sécurité
- [Mesures](docs/fr/benchmarks.md) : détection, faux positifs, vitesse
- [Règles](docs/rules.md) : les 175 règles

## Contribuer, signaler

- Bugs et faux positifs : [CONTRIBUTING.md](CONTRIBUTING.md).
- Vulnérabilités et contournements : en privé, voir [SECURITY.md](SECURITY.md).

## Licence et crédits

[GNU GPL v3.0 ou ultérieure](LICENSE). Le 8G Firewall et l'Ultimate AI Block List sont de Jeff Starr / [Perishable Press](https://perishablepress.com/), repris avec leurs lignes de crédit ; `app/8g.rules` n'est pas modifié. Règles SmallGuard, moteur et panneau : [Phenix Info](https://www.phenixinfo.fr/). Détails dans [LICENCE-ET-CREDITS.md](LICENCE-ET-CREDITS.md). Projet indépendant, sans lien avec HestiaCP.
