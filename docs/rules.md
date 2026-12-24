# Règles / Rules

> Fichier généré par `python3 tools/rules_doc.py`, ne pas modifier. / Generated file, do not edit.

175 règles : 121 signatures 8G v1.5 et 54 règles SmallGuard. L’expression Apache de chaque règle se lit dans l’onglet **Catalogue** ou par `v-smallguard8g catalogue`.

Colonne « Défaut » : active dès l’activation du domaine. Une option se change dans l’onglet **Protection** ; une signature 8G se désactive dans les réglages avancés.

## Firewall Rules by SmallGuard

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `SG-ENCODING` | Encodage URL invalide (contournement du décodage) | `sg_injections`, `apache_decode` | oui |
| `SG-EMPTY-UA` | User-Agent absent | `empty_ua` | non |
| `SG-TRAP` | Dossier piège visité | `honeypot` | non |
| `SG-WEBSHELL` | Recherche d’une porte dérobée PHP connue | `sg_core` | oui |
| `SG-SCANNER` | Scanner de vulnérabilités | `sg_core` | oui |
| `SG-WRAPPER` | Wrapper PHP dangereux (expect, phar…) | `sg_core` | oui |
| `SG-PLATFORM` | Sonde visant une autre plateforme | `sg_core` | oui |
| `SG-HEADERS` | Injection dans le User-Agent, le Referer ou un cookie | `sg_injections` | oui |
| `SG-SQLI` | Injection SQL | `sg_injections` | oui |
| `SG-XSS` | Script intersite (XSS) | `sg_injections` | oui |
| `SG-RCE` | Exécution de commande système | `sg_injections` | oui |
| `SG-PHP` | Injection de code ou d’objet PHP | `sg_injections` | oui |
| `SG-LFI` | Lecture de fichier système | `sg_injections` | oui |
| `SG-SSTI` | Injection de gabarit ou d’expression | `sg_injections` | oui |
| `SG-SSRF` | Requête vers un réseau interne ou cloud | `sg_injections` | oui |
| `SG-CRLF` | Injection d’en-tête HTTP | `sg_injections` | oui |
| `SG-PATH` | Injection dans le chemin de l’URL | `sg_injections` | oui |
| `APACHE-DECODE` | Apache Decode : 40 signatures 8G-QS rejouées sur les paramètres décodés | `apache_decode` | non |

## Fichiers et secrets

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `SG-LEAK` | Accès à un fichier sensible | `data_leak` | oui |
| `SG-HIDDEN` | Fichier ou dossier caché | `data_leak` | oui |
| `SG-SOURCE` | Gabarit ou fichier source exposé | `data_leak` | oui |
| `SG-BACKUP` | Accès à une sauvegarde ou un journal privé | `data_leak` | oui |
| `SG-FILE-BACKUP` | Sauvegarde de script ou configuration exposée | `data_leak` | oui |
| `SG-DB-DUMP` | Export de base de données exposé | `data_leak` | oui |
| `SG-PROBE` | Outil d’administration ou script suspect recherché | `data_leak` | oui |

## WordPress et PrestaShop

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `SG-WP-XMLRPC` | WordPress XML-RPC désactivé | `cms` | oui |
| `SG-WP-AUTHOR` | Énumération de comptes WordPress | `cms` | oui |
| `SG-WP-USERS` | Énumération des comptes WordPress | `cms` | oui |
| `SG-WP-BATCH` | API REST WordPress par lots sans connexion (wp2shell) | `cms` | oui |
| `SG-WP-UPGRADE` | Dossier de mise à jour WordPress | `cms` | oui |
| `SG-WP-UPLOAD` | Script PHP dans les uploads WordPress | `cms` | oui |
| `SG-WP-PRIVATE` | Répertoire de sauvegarde WordPress | `cms` | oui |
| `SG-WP-INSTALL` | Installateur WordPress | `cms` | oui |
| `SG-WP-INFO` | Empreinte de version WordPress | `cms` | oui |
| `SG-PS-UPLOAD` | Script exécutable dans les uploads PrestaShop | `cms` | oui |
| `SG-PS-PRIVATE` | Répertoire interne PrestaShop | `cms` | oui |
| `SG-PS-DEBUG` | Outils de débogage Symfony / PrestaShop | `cms` | oui |
| `SG-PS-MODULE` | Point d’entrée d’un module PrestaShop vulnérable | `cms` | oui |
| `SG-WP-ADMIN-INCLUDES` | Accès direct aux fichiers internes wp-admin | `wp_internal_php` | non |
| `SG-WP-CORE-PHP` | Accès direct PHP à wp-includes | `wp_internal_php` | non |
| `SG-WP-TINYMCE-PHP` | PHP de traduction TinyMCE accessible directement | `wp_internal_php` | non |
| `SG-WP-THEME-COMPAT` | Accès direct aux gabarits WordPress internes | `wp_internal_php` | non |

## Robots IA

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `SG-AI-BOT` | Robot d’entraînement ou de collecte IA | `ai_bots` | non |
| `SG-AI-SEARCH` | Robot de recherche ou assistant IA | `ai_search` | non |

## Serveur

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `SG-PMA` | Accès à phpMyAdmin / phpPgAdmin bloqué | `block_pma` | non |
| `SG-HOST` | En-tête Host non autorisé | `host_strict` | non |
| `SG-TRACE` | Méthode TRACE / TRACK interdite | `trace` | oui |

## En-têtes et directives

| Règle | Rôle | Option | Défaut |
|---|---|---|---|
| `HDR-HIDE-POWERED-BY` | X-Powered-By | `hide_powered_by` | oui |
| `HDR-INDEXES` | Listing des répertoires | `indexes` | oui |
| `HDR-NOSNIFF` | X-Content-Type-Options | `nosniff` | oui |
| `HDR-PERMISSIONS-POLICY` | Permissions-Policy | `permissions_policy` | non |
| `HDR-REFERRER-POLICY` | Referrer-Policy | `referrer_policy` | oui |
| `HDR-STATIC-CACHE` | Cache-Control | `static_cache` | non |
| `HDR-XFRAME` | X-Frame-Options | `xframe` | non |

## 8G — Paramètres

| Signature | Vise | Défaut |
|---|---|---|
| `8G-QS-001` | Paramètre URL suspect | oui |
| `8G-QS-002` | Paramètre URL suspect | oui |
| `8G-QS-003` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-004` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-005` | Injection SQL suspectée | oui |
| `8G-QS-006` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-007` | Paramètre URL suspect | oui |
| `8G-QS-008` | Paramètre URL suspect | oui |
| `8G-QS-009` | Paramètre URL suspect | oui |
| `8G-QS-010` | Paramètre URL suspect | oui |
| `8G-QS-011` | Exécution de commande suspectée | oui |
| `8G-QS-012` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-013` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-014` | Paramètre URL suspect | oui |
| `8G-QS-015` | Paramètre URL suspect | oui |
| `8G-QS-016` | Paramètre URL suspect | oui |
| `8G-QS-017` | Paramètre URL suspect | oui |
| `8G-QS-018` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-019` | Accès ou inclusion de fichier suspect | non |
| `8G-QS-020` | Injection SQL suspectée | oui |
| `8G-QS-021` | Paramètre URL suspect | oui |
| `8G-QS-022` | Paramètre URL suspect | oui |
| `8G-QS-023` | Accès ou inclusion de fichier suspect | oui |
| `8G-QS-024` | Paramètre URL suspect | oui |
| `8G-QS-025` | Paramètre URL suspect | oui |
| `8G-QS-026` | Paramètre URL suspect | oui |
| `8G-QS-027` | Paramètre URL suspect | oui |
| `8G-QS-028` | Paramètre URL suspect | oui |
| `8G-QS-029` | Paramètre URL suspect | oui |
| `8G-QS-030` | Paramètre URL suspect | oui |
| `8G-QS-031` | Paramètre URL suspect | oui |
| `8G-QS-032` | Paramètre URL suspect | oui |
| `8G-QS-033` | Paramètre URL suspect | oui |
| `8G-QS-034` | Paramètre URL suspect | oui |
| `8G-QS-035` | Paramètre URL suspect | oui |
| `8G-QS-036` | Paramètre URL suspect | oui |
| `8G-QS-037` | Exécution de commande suspectée | oui |
| `8G-QS-038` | Paramètre URL suspect | oui |
| `8G-QS-039` | Injection SQL suspectée | non |
| `8G-QS-040` | Injection SQL suspectée | oui |
| `8G-QS-041` | Injection SQL suspectée | oui |
| `8G-QS-042` | Injection SQL suspectée | oui |
| `8G-QS-043` | Exécution de commande suspectée | oui |

## 8G — Chemin

| Signature | Vise | Défaut |
|---|---|---|
| `8G-URI-001` | Chemin URL suspect | oui |
| `8G-URI-002` | Chemin URL suspect | oui |
| `8G-URI-003` | Chemin URL suspect | oui |
| `8G-URI-004` | Chemin URL suspect | oui |
| `8G-URI-005` | Chemin URL suspect | oui |
| `8G-URI-006` | Chemin URL suspect | oui |
| `8G-URI-007` | Chemin URL suspect | oui |
| `8G-URI-008` | Chemin URL suspect | oui |
| `8G-URI-009` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-010` | Chemin URL suspect | oui |
| `8G-URI-011` | Chemin URL suspect | oui |
| `8G-URI-012` | Chemin URL suspect | oui |
| `8G-URI-013` | Chemin URL suspect | oui |
| `8G-URI-014` | Chemin URL suspect | oui |
| `8G-URI-015` | Chemin URL suspect | oui |
| `8G-URI-016` | Chemin URL suspect | oui |
| `8G-URI-017` | Chemin URL suspect | oui |
| `8G-URI-018` | Chemin URL suspect | oui |
| `8G-URI-019` | Chemin URL suspect | oui |
| `8G-URI-020` | Injection SQL suspectée | oui |
| `8G-URI-021` | Chemin URL suspect | oui |
| `8G-URI-022` | Chemin URL suspect | oui |
| `8G-URI-023` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-024` | Chemin URL suspect | oui |
| `8G-URI-025` | Chemin URL suspect | oui |
| `8G-URI-026` | Injection SQL suspectée | oui |
| `8G-URI-027` | Chemin URL suspect | oui |
| `8G-URI-028` | Chemin URL suspect | oui |
| `8G-URI-029` | Chemin URL suspect | oui |
| `8G-URI-030` | Chemin URL suspect | oui |
| `8G-URI-031` | Chemin URL suspect | oui |
| `8G-URI-032` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-033` | Injection SQL suspectée | oui |
| `8G-URI-034` | Injection SQL suspectée | oui |
| `8G-URI-035` | Injection SQL suspectée | oui |
| `8G-URI-036` | Chemin URL suspect | oui |
| `8G-URI-037` | Chemin URL suspect | oui |
| `8G-URI-038` | Injection SQL suspectée | oui |
| `8G-URI-039` | Exécution de commande suspectée | oui |
| `8G-URI-040` | Exécution de commande suspectée | oui |
| `8G-URI-041` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-042` | Chemin URL suspect | oui |
| `8G-URI-043` | Chemin URL suspect | oui |
| `8G-URI-044` | Chemin URL suspect | oui |
| `8G-URI-045` | Exécution de commande suspectée | oui |
| `8G-URI-046` | Injection SQL suspectée | oui |
| `8G-URI-047` | Chemin URL suspect | oui |
| `8G-URI-048` | Accès à un script PHP ciblé par 8G | oui |
| `8G-URI-049` | Chemin URL suspect | oui |
| `8G-URI-050` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-051` | Chemin URL suspect | oui |
| `8G-URI-052` | Chemin URL suspect | oui |
| `8G-URI-053` | Chemin URL suspect | oui |
| `8G-URI-054` | Injection SQL suspectée | oui |
| `8G-URI-055` | Injection SQL suspectée | oui |
| `8G-URI-056` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-057` | Accès ou inclusion de fichier suspect | oui |
| `8G-URI-058` | Injection SQL suspectée | oui |

## 8G — User-Agent

| Signature | Vise | Défaut |
|---|---|---|
| `8G-UA-001` | Agent utilisateur suspect | oui |
| `8G-UA-002` | Agent utilisateur suspect | oui |
| `8G-UA-003` | Agent utilisateur suspect | non |
| `8G-UA-004` | Agent utilisateur suspect | oui |
| `8G-UA-005` | Agent utilisateur suspect | oui |
| `8G-UA-006` | Agent utilisateur suspect | oui |
| `8G-UA-007` | Agent utilisateur suspect | oui |
| `8G-UA-008` | Agent utilisateur suspect | oui |
| `8G-UA-009` | Agent utilisateur suspect | oui |
| `8G-UA-010` | Agent utilisateur suspect | oui |
| `8G-UA-011` | Agent utilisateur suspect | oui |
| `8G-UA-012` | Agent utilisateur suspect | oui |
| `8G-UA-013` | Agent utilisateur suspect | oui |
| `8G-UA-014` | Agent utilisateur suspect | oui |

## 8G — Nom DNS distant

| Signature | Vise | Défaut |
|---|---|---|
| `8G-RH-001` | Hôte distant suspect | non |

## 8G — Referer

| Signature | Vise | Défaut |
|---|---|---|
| `8G-REF-001` | Injection SQL suspectée | oui |
| `8G-REF-002` | Exécution de commande suspectée | oui |
| `8G-REF-003` | Référent HTTP suspect | oui |
| `8G-REF-004` | Référent HTTP suspect | oui |

## 8G — Méthode

| Signature | Vise | Défaut |
|---|---|---|
| `8G-METHOD-001` | Méthode HTTP interdite | oui |
