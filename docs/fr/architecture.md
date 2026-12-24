# Architecture

[English](../en/architecture.md) · [Retour au README](../../README.fr.md)

## Chemin d'une requête

```mermaid
flowchart LR
  V[Visiteur] --> N[Nginx]
  N -->|fichiers statiques| V
  N --> A[Apache]
  A --> S{Règles SmallGuard}
  S -->|refus 403| L[blocked.log]
  S -->|accepté| P[PHP]
  L --> J[Activité et Fail2ban]
```

Le moteur Python n'est jamais sur le chemin d'une requête. Il génère un fichier de règles `mod_rewrite` par domaine ; Apache fait le reste.

## Fichiers installés

SmallGuard ne modifie aucun fichier de HestiaCP.

| Rôle | Emplacement |
|---|---|
| Règles d'un domaine | `/home/<compte>/conf/web/<domaine>/apache2.conf_smallguard8g` et `apache2.ssl.conf_smallguard8g` : l'inclusion personnalisée prévue par HestiaCP, conservée par `v-rebuild-web-domains` et les mises à jour |
| Refus de phpMyAdmin par nginx (facultatif) | `nginx.conf_smallguard8g` et `nginx.ssl.conf_smallguard8g`, au même endroit |
| Moteur | `/usr/local/lib/smallguard8g/` : Python, bibliothèque standard seule |
| Commande | `/usr/local/hestia/bin/v-smallguard8g` |
| Pages du panneau | `/usr/local/hestia/web/plugins/smallguard8g/` |
| Menu et boucliers | `/usr/local/hestia/web/js/custom_scripts/smallguard8g.php`, point d'extension `custom_scripts` de HestiaCP |
| Journal | `/var/log/smallguard8g/blocked.log`, rotation de 30 jours |

HestiaCP n'a pas de mécanisme officiel d'extensions : `web/plugins/` est un dossier propre à SmallGuard.

## Sources

| Fichier | Contenu |
|---|---|
| `app/sg8g.py` | Règles SmallGuard, génération, journaux, bannissements, commande |
| `app/8g.rules` | 8G Firewall v1.5, non modifié, empreinte vérifiée à l'installation |
| `panel/index.php` | Droits, actions, lecture des données |
| `panel/view.php` et les autres pages | Affichage |
| `panel/menu.php`, `menu.js` | Entrée de menu et boucliers de la page Web |
| `tools/rules_doc.py` | Génère `docs/rules.md` |

## Ordre des règles

1. Pièges (`SG-WEBSHELL`, `SG-TRAP`), pour que la jail « piège » les voie avant toute autre règle.
2. Signatures 8G, par groupe. Un pré-filtre saute un groupe entier quand aucune signature ne correspond.
3. Fichiers sensibles, CMS, robots, serveur.
4. Firewall Rules by SmallGuard, sur les paramètres décodés par `unescape()` d'Apache.

Une requête sans paramètres saute d'un seul test toutes les règles qui les concernent.

## Écrire une configuration sans casser Apache

1. Verrou exclusif : une seule modification à la fois.
2. Contrôle du compte et du domaine auprès de HestiaCP, refus des liens symboliques et des fichiers que SmallGuard n'a pas écrits.
3. Écriture par fichier temporaire puis renommage.
4. `apache2ctl configtest`, et `nginx -t` si un fichier nginx change, puis un seul rechargement.
5. Au moindre refus, les fichiers précédents sont rétablis.

## Modèle de sécurité

- Le panneau est réservé à l'administrateur HestiaCP, hors mode « se connecter en tant que ». Il utilise la session et le jeton CSRF de HestiaCP.
- Il appelle la commande par la règle `sudo` de HestiaCP, avec `escapeshellarg`. Le moteur revalide chaque argument : le panneau n'est pas une frontière de confiance.
- Python tourne en mode isolé (`-I`) : ni `PYTHONPATH`, ni modules du dossier courant.
- Le journal ne contient jamais la requête complète, les cookies ni le corps POST : seulement le texte qui a déclenché la règle et le User-Agent.
- Si une sauvegarde est restaurée sur un serveur sans SmallGuard, l'inclusion reste valide ; la journalisation est simplement ignorée.

## Format du journal

```text
SG8G|date|domaine|ip|règle|-|-|méthode|chemin|statut|"texte détecté"|"User-Agent"
```
