# V0.4.49 — Revue de code et publication (2026-12-24)

**Aucune règle modifiée** : pas de domaine à réenregistrer depuis la 0.4.48.

- **`v-smallguard8g reapply`** (nouvelle commande) : régénère les domaines après une mise à jour, réglages conservés. Apache est contrôlé et rechargé une fois pour tous, au lieu d'une fois par domaine. Si le lot est refusé, chaque domaine est repris seul et seul celui qui est en défaut garde son ancienne configuration. `reapply-all.sh` appelle cette commande.
- **Délais** : 120 secondes au lieu de 15 pour contrôler ou recharger Apache et nginx. Sur un serveur chargé, 15 secondes pouvaient faire annuler une configuration valide.
- **Retour arrière** : un service qui ne répond plus n'interrompt plus la remise en état et ne masque plus l'erreur d'origine.
- **Moteur** : préparation et écriture d'un domaine séparées ; catalogue et domaines HestiaCP lus une seule fois par commande ; version des règles dans une constante (`RULES_VERSION`).
- **Conventions HestiaCP** : en-tête `# info`, `# options`, `# example` dans `v-smallguard8g`. L'installateur annonce le nombre de domaines à réenregistrer.
- **Panneau** : l'alerte « à réenregistrer » donne la commande groupée ; dans *Activité*, le User-Agent d'une détection `SG-HEADERS` est surligné.
- **Documentation** : README raccourcis, `docs/` en français et en anglais, liste des 175 règles générée depuis le moteur, captures refaites.
- **Intégration continue** : shellcheck ajouté. Nouveaux contrôles : échappement de toute donnée affichée, liens de la documentation, liste des règles à jour.
- Tests : 385.

# V0.4.48 — Lacunes face à OWASP CRS et pièges (2026-12-23)

**Domaines à réenregistrer** : `sudo bash reapply-all.sh`. Signatures 8G inchangées.

- **Méthode** : essais officiels de CRS 4.32 (niveau 1) rejoués en GET. Sur les 938 qui concernent PHP sous Linux, 522 refusés contre 371.
- **`SG-HEADERS`** (nouvelle) : injections nettes dans le User-Agent, le Referer et les cookies. Seul le fragment d'attaque est journalisé, jamais le cookie.
- **`SG-HIDDEN`** (nouvelle) : tout fichier ou dossier caché, sauf `.well-known`.
- **`SG-WEBSHELL`** (nouvelle) : portes dérobées PHP connues, testées avant 8G.
- **`SG-TRAP`** (nouvelle, facultative) : dossier piège `/admin-backup/`. Jail `smallguard8g-trap` dans le guide Auto-Ban, désactivée par défaut.
- **Complétées** : `SG-SQLI`, `SG-XSS`, `SG-RCE`, `SG-PHP`, `SG-LFI`, `SG-SSRF`, `SG-CRLF`, `SG-SOURCE`, `SG-PROBE`.
- **Corrigé** : une recherche comme « split system (3 unités) » n'est plus prise pour une commande.
- Filtre Fail2ban `smallguard8g` : `SG-PATH`, `SG-HEADERS`, `SG-WEBSHELL` et `SG-TRAP` ajoutées (recopier l'étape 1 si cette jail est utilisée).
- Tests : 373.

# V0.4.47 — Activité à l'heure du serveur (2026-12-23)

- **Journal des blocages** : heure du serveur, même quand Apache écrit dans un autre fuseau (une heure de retard constatée). Les filtres « Du » et « Au » suivent le même jour.
- Aucun changement des règles : pas de réenregistrement depuis la 0.4.46.
- Tests : 362.

# V0.4.46 — Failles WordPress, PrestaShop et OWASP CRS de 2026 (2026-12-23)

**Domaines à réenregistrer** : `sudo bash reapply-all.sh` les régénère tous, réglages conservés. Signatures 8G inchangées.

- **WordPress** — `SG-WP-BATCH` : API REST par lots sans session (wp2shell, CVE-2026-63030) ; `SG-WP-UPGRADE` : dossier de mise à jour (CVE-2026-119977, déjà refusée en partie par 8G) ; `SG-WP-UPLOAD` étendue à `wp-rocket-config`, `languages`, `fonts` et aux dépôts `wp-media-*.php` (CVE-2026-125812) ; `SG-WP-USERS` lit `rest_route` décodé.
- **PrestaShop** — `SG-PS-MODULE` : blocs ESI de LiteSpeed Cache (CVE-2026-129968) et fichiers publics de Slider Revolution (CVE-2026-117360) ; `SG-PS-DEBUG` : `_profiler` et `_wdt` (GHSA-cw6r-fp2q-93mx) ; `SG-PHP` : objets sérialisés dont la classe contient un chiffre, et forme `C:` (filtres à facettes, CVE-2026-54159).
- **D'après OWASP CRS 4.26 à 4.32** — `SG-PATH` : injections SQL, commandes, PHP et gabarits dans le chemin ; `SG-SSTI` : appels dans `{{ }}` et `#{ }`, Velocity, FreeMarker, Smarty ; `SG-SCANNER` : outils récents ; `SG-LEAK` : `.aws`, `.kube`, `.claude`, `.cursor`, `.terraform`, `.git-credentials`, `.my.cnf`, `secrets.json`, `sftp.json`…
- `SG-SSTI` : longueur bornée, une requête faite pour ralentir le filtre coûte deux fois moins.
- `reapply-all.sh` : régénère les domaines à réenregistrer (`--list`, `--all`).
- Non filtrable ici : php2shell (PHP à mettre à jour) et les attaques envoyées dans le corps POST.
- Tests : 358.

# V0.4.45 — Présentation identique sur tous les onglets (2026-12-23)

- **Chiffres clés** : quatre cartes centrées de même taille (icône, valeur, intitulé, précision) sur les six onglets, toujours sous le menu. Un seul composant : `panel/kpis.php`.
- **Protection** : le bandeau passe sous le menu, qui ne change plus de place d'un onglet à l'autre. Les cartes « blocages » et « signature la plus déclenchée » ouvrent l'activité correspondante. La mini-courbe est retirée : l'histogramme complet est dans Activité.
- **Activité et Bannissements** : une seule barre pour la recherche d'IP, l'état, la portée et la période.
- **Catalogue, Auto-Ban, Informations** : mêmes cartes ; règles actives du domaine et résultat du diagnostic visibles en tête de Catalogue.
- Boutons principaux et filtre actif dans la couleur d'accent du panneau, en clair comme en sombre. Milliers séparés partout.
- Aucun changement des règles Apache, du moteur ni des données.
- Tests : 348.

# V0.4.44 — Source de chaque ban (2026-12-23)

- **Colonne « Source »** dans « Toutes les IP bannies », et même information dans la fiche d'une IP : signature SmallGuard, requête (« GET /s.php et 3 autres ») ou service refusé. Pour une récidive, les jails qui avaient déjà banni l'IP et leur nombre de bans (« Après apache-abuse ×5 »).
- Lue dans la base Fail2ban, qui garde les dernières lignes de journal de chaque ban. Les paramètres d'URL et les noms de compte ne sont pas repris. Si Fail2ban n'a rien gardé, le service protégé par la chaîne du pare-feu est affiché.
- **« Bannie par »** : la chaîne du pare-feu n'est plus répétée à côté de la jail (« recidive RECIDIVE »).
- Tests : 344.

# V0.4.43 — Cartes centrées et temps restant explicite (2026-12-23)

- **Cartes de chiffres** d'Activité et de Bannissements : contenu centré, pictogramme de couleur, chiffre plus grand.
- **Cartes cliquables** dans Bannissements : chacune ouvre le bloc de détail correspondant.
- **Temps restant** : « encore 8 j » au lieu de « 8 j », avec une barre qui montre la part du ban encore à courir et la date de fin au survol. Dans le tableau complet, la colonne « Fin » devient « Temps restant ».
- Tests : 336 (2 nouveaux).

# V0.4.42 — Activité et Bannissements simplifiés (2026-12-23)

- **Recherche d'une IP** en haut des deux onglets : ouvre directement sa fiche.
- **Classements numérotés** : domaines, IP, signatures, listes, jails et récidivistes.
- **Activité** : trois chiffres, l'histogramme, puis domaines (ou signatures, en vue d'un domaine) et IP côte à côte. En vue globale, les signatures sont repliées. Les filtres du journal s'ouvrent à la demande et restent ouverts quand un filtre est actif.
- **Bannissements** : une phrase d'état, quatre chiffres, les 5 derniers bans et les 5 listes qui bloquent le plus. Le reste est replié : toutes les IP bannies, proches du ban et récidivistes, historique Fail2ban, détails du pare-feu. Un bloc ouvert le reste pendant la session.
- **Retirés d'Activité** : la part du « top 5 IP » et le nombre de signatures. Aucune autre donnée n'est supprimée.
- Affichage seul : ni règle ni configuration Apache modifiée, aucune bibliothèque ajoutée.
- Tests : 334 (6 nouveaux, dont l'imbrication des balises HTML).

# V0.4.41 — Heures du serveur et effet réel des listes IP (2026-12-23)

- **Heures de Bannissements** : elles suivaient le fuseau du PHP du panneau (UTC par défaut) et pouvaient s'écarter des journaux, d'une heure en hiver à Paris. Tout l'onglet utilise maintenant le fuseau du serveur : bans, événements, histogramme, détections, heure du relevé.
- **Fiche d'une IP présente dans une liste** : le badge dit si la liste coupe vraiment l'accès web.
  - « Bloquée par liste IP » : une règle DROP ou REJECT chargée couvre les ports 80 et 443 avant tout ACCEPT.
  - « Listée, non bloquée », avec la raison : aucune règle, règle suspendue, non chargée, placée après l'ACCEPT web, limitée à d'autres ports, ou liste d'autorisation.
  - L'état est lu dans l'ordre réel de la chaîne INPUT, en IPv4 et en IPv6. « Bannie » reste prioritaire.
- Tests : 328 (11 nouveaux).

# V0.4.40 — Revue avant publication (2026-12-22)

- **Pages d'erreur nginx** : l'option phpMyAdmin écrivait `error_page 403` dans le bloc `server` (V0.4.38 et V0.4.39). nginx abandonne alors toutes les directives `error_page` héritées, dont les pages 404, 410 et 50x de HestiaCP. La directive est retirée : HestiaCP définit déjà la page 403 au niveau `http`. Les domaines concernés passent « à réenregistrer » (pages d'erreur nginx).
- **Installation depuis git** : `SHA256SUMS` citait un cache d'outil que git ignore ; `install.sh` refusait donc tout clone. Les fichiers cachés sont exclus des sommes, et un test le vérifie.
- **install.sh** : le contrôle de `mod_rewrite` (`apache2ctl -M | grep -q` sous `pipefail`) pouvait échouer au hasard sur un serveur correct. La sortie est maintenant lue en entier avant le test.
- **Comptes et domaines ignorés** : les comptes avec majuscule, chiffre initial ou point, et les domaines à extension internationalisée (`.xn--…`), n'apparaissaient pas dans le panneau. Les formats suivent ceux de HestiaCP.
- **Fiche d'une IP** : « Bans sur 7 jours » affichait 0 pour une IP bannie mais absente des 10 premières et des 60 derniers événements. Le compte porte maintenant sur toute la période.
- **uninstall.sh** : retire aussi `/run/smallguard8g`. Python est lancé en mode isolé (`-I`) dans les deux scripts.
- **Intégration continue** : 35 tests échouaient sans root ; ils passent. Python 3.9 et 3.13.
- **Dépôt** : adresse officielle renseignée, IP et noms de compte réels retirés des tests et de la documentation, en-tête de licence dans tous les fichiers, captures refaites, limites et faux positif connu de `8G-QS-040` indiqués dans le README anglais.
- Tests : 317 (6 nouveaux).

# V0.4.39 — Alias phpPgAdmin non remplacé par HestiaCP (2026-12-18)

- **Constat en production** : après la mise à jour 1.10.11, `/etc/nginx/conf.d/phppgadmin.inc` contenait encore le modèle brut, avec `location /%pga_alias%`. SmallGuard lisait `%pga_alias%` comme un alias, le refusait, et l'enregistrement échouait sur tous les domaines ayant l'option phpMyAdmin (30 sur 30). Rien n'était écrit : les domaines gardaient leur configuration précédente.
- **Correction** : un marqueur de modèle non remplacé (`%nom%`) n'est plus pris pour un alias. phpPgAdmin reste couvert par son nom par défaut, `phppgadmin`.
- **Message d'erreur** : un alias réellement invalide est maintenant nommé, avec le fichier d'où il vient. Par exemple : `Alias « pma;x », lu dans /usr/local/hestia/conf/hestia.conf (DB_PMA_ALIAS)`.
- Tests : 311 (2 nouveaux, dont le fichier tel que trouvé sur le serveur).

# V0.4.38 — Compatibilité HestiaCP 1.10.11 (2026-12-18)

- **phpMyAdmin servi par nginx** : avec nginx en proxy, HestiaCP 1.10.11 supprime `/etc/apache2/conf.d/phpmyadmin.inc` et sert phpMyAdmin et phpPgAdmin par nginx (`/etc/nginx/conf.d/phpmyadmin.inc`). Ces requêtes n'atteignaient plus Apache : l'option « phpMyAdmin et phpPgAdmin » ne bloquait plus rien.
  - L'option écrit maintenant aussi `nginx.conf_smallguard8g` et `nginx.ssl.conf_smallguard8g` dans le dossier du domaine. Les modèles proxy de HestiaCP les chargent à la fin du bloc `server`.
  - Le refus est un `if ($uri ~* "^/+(alias…)(/|$)") { return 403; }` au niveau `server`, évalué avant le choix de la `location`. Une `location` en regex aurait laissé passer `/phpmyadmin/index.php`, pris en charge par la `location` imbriquée de HestiaCP.
  - La page 403 du domaine (`/error/403.html`) est servie si elle existe.
  - Vérifié sur un vrai nginx avec le fichier de HestiaCP 1.10.11 : `/phpmyadmin`, `/phpmyadmin/index.php`, `/phpMyAdmin/`, `//phpmyadmin/`, `/%70hpmyadmin/`, `/x/../phpmyadmin/` et l'alias personnalisé renvoient 403 ; `/blog/phpmyadmin/` et le reste du site passent.
  - Application sûre : le fichier est validé par `nginx -t`, nginx n'est rechargé que si le fichier a changé, et Apache comme nginx reviennent à l'état précédent en cas d'échec.
  - Un modèle nginx personnalisé qui sert phpMyAdmin sans charger `nginx.conf_*` est refusé avec un message clair, au lieu d'une protection qui ne serait qu'apparente.
  - Un fichier nginx du même nom qui n'a pas été écrit par SmallGuard n'est pas modifié.
  - La désactivation et la désinstallation retirent aussi les fichiers nginx, y compris un fichier resté seul.
- **Alias** : ils sont aussi lus dans les fichiers nginx (`location /alias`). phpPgAdmin est pris en compte si l'un de ses fichiers, Apache ou nginx, existe.
- **À réenregistrer** : un domaine qui a l'option mais pas encore le fichier nginx passe « à réenregistrer » avec le motif « phpMyAdmin passé à nginx ».
- **Panneau** : sous l'option, une note indique que phpMyAdmin est servi par nginx et que ses refus n'apparaissent pas dans l'onglet Activité. L'onglet Informations est complété.
- **Inventaire** : quand `v-list-sys-inventory` existe (HestiaCP 1.10.11 et plus), la liste des domaines tient en un seul appel au lieu d'un appel par compte. Si la commande est absente ou que sa réponse est inattendue, l'ancien inventaire est utilisé.
- Revue des autres changements de la 1.10.11, sans impact sur SmallGuard : isolation des pools PHP-FPM (`ProxyPassMatch`), blocage de `.env` par Apache, fichiers de `conf/mail/` déplacés, ancienne API, PHP 8.5.14 dans le panneau.
- Tests : 309 (19 nouveaux, dont un passage par `nginx -t` réel).

# V0.4.37 — IP les plus bloquées dans Activité (2026-12-15)

- **Bloc « IP les plus bloquées »** (top 5, dernières 24 h) sous « Signatures les plus déclenchées », dans la même portée (tous les domaines ou un domaine).
  - En vue globale, chaque IP affiche le nombre de domaines touchés ; en vue domaine, la signature qu'elle déclenche le plus.
  - Un clic filtre le journal sur l'IP ; la loupe ouvre sa fiche dans Bannissements (ban, détections, exemption).
- **Compteur « top 5 IP »** à côté de « IP distinctes » : part des blocages due aux 5 premières IP. Un pourcentage élevé signale quelques scanners à bannir, un pourcentage bas du bruit dispersé.
- **Calcul** : fait dans le même passage sur les journaux que la synthèse, sans lecture supplémentaire ; détail mémorisé pour 50 000 IP au plus.
- Tests : 290 (6 nouveaux).

# V0.4.36 — Totaux des listes IP et cohérence des chiffres (2026-12-14)

- **Compteur « Listes IP »** : paquets rejetés en valeur, puis le total des entrées et le nombre de listes (« 25 664 entrées · 4 listes ») ; la liste en tête est donnée au survol.
- **Tableau des listes IP** :
  - ligne de total : nombre de listes (et de listes non chargées), entrées, paquets rejetés et volume ;
  - le volume de chaque liste s'affiche au survol de ses paquets ;
  - une liste sans date de mise à jour affiche « — ».
- **Cohérence compteur ↔ tableau** : le compteur additionnait toutes les règles « match-set », alors que le tableau ne montrait que les listes déclarées dans HestiaCP. Les listes absentes de HestiaCP figurent maintenant aussi dans le tableau : action ipset de Fail2ban (`f2b-*`), outil tiers, ou liste citée par une règle mais absente du noyau. Elles portent la mention « Hors HestiaCP », et la règle qui les utilise apparaît comme « règle hors HestiaCP ». Le total du tableau est désormais égal au compteur. La copie de travail `*-tmp` de HestiaCP reste masquée. Les alertes de santé ne portent que sur les listes de HestiaCP.
- **Ordre identique dans le panneau et en ligne de commande** : `v-smallguard8g bans` trie aussi les listes par paquets rejetés.
- **Chaînes du pare-feu** : ligne de total (IP et paquets), égale au compteur « Fail2ban ».
- **Compteur « Fail2ban »** : la période est précisée (« 145 bans sur 24 h »), comme pour SmallGuard.
- **Lisibilité** : les notes des compteurs passent sur deux lignes au lieu d'être tronquées (coupure seulement après « · ») ; tous les nombres de l'onglet utilisent le même séparateur de milliers (bans par jail, récidivistes, réseaux, fiche).
- Tests : 284 (9 nouveaux).

# V0.4.35 — Détections Fail2ban et « Proches du ban » (2026-12-14)

- **Constat** : une IP à 4 détections sur 5 (`apache-404`) apparaissait « Non bannie » sans rien d'autre. La fiche ne lisait que les lignes `Ban`/`Unban` du journal ; les lignes `Found` étaient ignorées.
- **Fiche de l'IP** :
  - bloc « Détections Fail2ban » par jail, avec le nombre de détections dans la fenêtre `findtime` comparé au seuil `maxretry` (« apache-404 · 4/5 en 10 min »), la première et la dernière détection, et le total sur 7 jours ;
  - état « Sous surveillance » (orange) tant qu'il reste des détections dans la fenêtre ;
  - « Exemption » : la fiche indique les jails dont la liste `ignoreip` contient l'IP, ou qui l'ont exemptée d'après le journal (`Ignore … by ip|command|dns`) ; l'état passe à « Exemptée (ignoreip) » quand toutes les jails l'exemptent.
- **Onglet Bannissements, tableau « Proches du ban »** (triable) : IP à deux détections ou moins du seuil dans la fenêtre de leur jail, triées par taux de remplissage ; colonnes « Avant ban » (« imminent » au seuil), « Fenêtre », « Dernière », et loupe vers la fiche. Les IP exemptées et celles déjà bannies dans la jail sont exclues.
- **Comptage fidèle à Fail2ban** : une détection n'est comptée que si elle est postérieure au dernier ban de l'IP dans la jail (Fail2ban remet le compteur à zéro au ban). Date de détection prise dans la ligne (`Found IP - date`). Lignes `Found …, bad` (observateur) et `Ignore …, expired bantime` écartées.
- **Seuils** : `fail2ban-client -d` (configuration, lecture seule), mis en cache une heure dans `/run/smallguard8g` (0600), cache invalidé si un fichier de jails change ; durées `10m`, `1h 30m`, `1d12h`… converties comme Fail2ban. Si les seuils sont illisibles, une alerte le signale et le tableau ne s'affiche pas.
- Tests : 275 (21 nouveaux).

# V0.4.34 — Bannissements : tri, liste la plus active, pictogrammes (2026-12-13)

- **Tableaux triables** : bans en cours, derniers événements, listes IP et règles qui rejettent le plus. Clic sur un en-tête : décroissant, puis croissant ; flèche sur la colonne active, `aria-sort` pour les lecteurs d'écran. Dates, durées restantes (permanent en dernier), récidives, paquets et volumes triés sur leur valeur brute, IP en ordre numérique. Tri côté navigateur, aucun appel serveur ; compatible avec le filtre instantané.
- **Liste qui bloque le plus** : les listes ipset sont triées par paquets rejetés (auparavant par nombre d'entrées), la première porte l'étiquette « bloque le plus », la colonne « Paquets rejetés » a sa jauge, et le compteur « Listes IP » affiche « en tête : <liste> ».
- **Pictogramme** : le bouton texte « Fiche » des bans en cours devient une loupe (`title` et `aria-label` « Fiche de <IP> »).
- **Correctif** : la synthèse des bannissements transmet l'heure de référence au comptage SmallGuard (test qui dépendait de l'horloge réelle).
- Tests : 254 (4 nouveaux).

# V0.4.33 — 8G-QS-040 conservée (2026-12-12)

- **`8G-QS-040` reste active par défaut** (choix de l'exploitant) : retour à la liste de signatures désactivées de la 0.4.31 (`8G-UA-003`, `8G-RH-001`, `8G-QS-019`, `8G-QS-039`), plus de pré-cochage au réenregistrement. Limite documentée (README, onglet Informations) : à désactiver sur un domaine dont les recherches avec apostrophe sont refusées.
- Tout le reste de la 0.4.32 est conservé : contournements corrigés (`SG-RCE`, `SG-XSS`, `SG-SSTI`), panneau en un appel, lecture du journal 2,4 fois plus rapide, code mort retiré.
- Domaine réenregistré avec l'archive 0.4.32 : `8G-QS-040` y a été désactivée ; la réactiver dans « Règles » puis enregistrer.
- Tests : 250 ; banc Apache réel : avec `8G-QS-040`, attaques bloquées et « offre d'alternance » refusée ; sans elle, 17 recherches servies et attaques toujours bloquées.

# V0.4.32 — Revue, optimisation et fuzzing (2026-12-12)

- **Faux positifs français** (mesure) : `8G-QS-040`, signature 8G d'origine, refuse 16 recherches courantes sur 40 dès qu'une apostrophe ou un guillemet précède « set », « alter », « cast », « null », « script », « load »… (« offre d'alternance », « l'alternative », « fiche d'information description »). Désactivée par défaut dans l'archive 0.4.32, **réactivée en 0.4.33**.
- **Contournements corrigés** (fuzzing de mutations) :
  - `SG-RCE` : « && curl http://… | sh » et « ;+wget+http… » passaient (séparateur exigé après l'argument de la commande).
  - `SG-XSS` : sortie de chaîne JavaScript (`'-alert(1)-'`, `";prompt\`1\``) et balise doublement encodée (`%253Cscript`).
  - `SG-SSTI` : balises serveur ERB/ASP/JSP (`<%= 7*7 %>`).
- **Réenregistrement demandé** : les domaines générés avant 0.4.32 passent « à réenregistrer » pour recevoir ces règles.
- **Panneau plus rapide** : domaines, catalogue et état du moteur arrivent par un seul appel privilégié (`v-smallguard8g panel`) au lieu de trois ; chaque partie échoue seule.
- **Journal plus rapide** : lecture des blocages 2,4 fois plus rapide (50 000 lignes : 678 → 280 ms) — expressions précompilées, détail de fin de ligne lu sans retour arrière, dates comparées en secondes.
- **Code mort** : variable `$sgBListPackets`, commentaire CSS orphelin des profils ; outil `ipset` résolu une fois par fiche d'IP.
- Tests : 250 (8 nouveaux, dont Apache réel : 17 recherches françaises servies, 14 attaques bloquées, en encodage navigateur et formulaire).

# V0.4.31 — Blocages réseau dans « Bannissements » (2026-12-11)

- **Compteurs par couche** en tête d'onglet : paquets rejetés au total (iptables et ip6tables, octets), puis par origine — **ports fermés** (politique DROP de la chaîne), **règles du pare-feu** HestiaCP (DROP/REJECT de Serveur › Pare-feu), **listes IP** (règles `match-set`, avec nombre d'IP et de listes), **Fail2ban** (chaînes `fail2ban-*`, avec IP bannies et bans de la période) — et **SmallGuard HTTP** (403 de la période). Un paquet n'est compté qu'une fois : il s'arrête à la première règle qui le rejette.
- **Paquets rejetés par origine** : barre de répartition et légende (paquets, part, volume) ; palette catégorielle validée (daltonisme, clair et Dark), valeurs toujours écrites.
- **Règles qui rejettent le plus** : 12 premières (origine, chaîne, IPv4/IPv6, source, cible et détail, paquets, volume), politiques comprises ; les IP bannies une à une restent dans « Chaînes du pare-feu ».
- Relevé horodaté et bouton **Actualiser** ; rappel des commandes `bans`, `lookup`, `unban` (JSON).
- Alerte si iptables est illisible.
- Correctif : la classe de mise en page `.sgw-stack` (Auto-Ban, Informations) n'est plus touchée par la barre de répartition (`.sgw-share`).
- Tests : 242 (2 nouveaux : classement des paquets par origine, iptables absent).

# V0.4.30 — Onglet Bannissements (2026-12-11)

- **Nouvel onglet « Bannissements »**, entre Activité et Catalogue : vue globale du serveur, tous domaines.
  - Synthèse : IP bannies en ce moment, bans Fail2ban sur 24 h ou 7 jours, IP dans les listes ipset, blocages SmallGuard (lien vers Activité).
  - Graphique des bans par heure (24 h) ou par jour (7 jours) ; jails avec bans de la période et bans en cours ; jails sans ban.
  - Bans en cours réunis par IP : jails Fail2ban (base `fail2ban.sqlite3`, table `bips`, en lecture seule) et chaînes HestiaCP (`banlist.conf`), depuis, fin ou « permanent », récidive ; filtre instantané.
  - Derniers Ban et levées (`fail2ban.log` et sa rotation, 400 000 lignes au plus par fichier, arrêt dès la sortie de la fenêtre) ; IP récidivistes ; réseaux récurrents (/24, /64, au moins deux IP).
  - Listes ipset de HestiaCP (`ipset.conf`) : type de source, entrées chargées (`ipset list -t`), règle qui les utilise (`rules.conf`, `rules6.conf`), paquets rejetés (compteurs `iptables -L -v -n -x`, IPv4 et IPv6), mise à jour automatique.
  - Chaînes `fail2ban-*` : IP bloquées et paquets rejetés.
  - Alertes : pare-feu HestiaCP désactivé, base ou journal Fail2ban illisible, erreur « Failed to execute ban », liste absente du noyau, liste utilisée par aucune règle active.
- **Fiche d'une IP** (`lookup`) : chaînes, jails et fin de ban, listes ipset qui la contiennent (`ipset test`, même famille IPv4/IPv6), bans sur 7 jours, blocages SmallGuard, réseau, AbuseIPDB.
- **Débannir partout** (`unban`) : formulaire POST, jeton HestiaCP, case de confirmation, IP validée en PHP et en Python. `fail2ban-client unban IP` (les actions des jails retirent leur ban HestiaCP), puis `v-delete-firewall-ban IP ALL` sous `/run/hestia-firewall.lock` pour un ban restant. Les listes ipset ne sont jamais modifiées.
- Commandes système par chemin absolu, environnement minimal, 5 s au plus ; tout est facultatif : sans ipset, iptables ou Fail2ban, l'onglet affiche ce qui reste disponible.
- **Correctif d'affichage** : les jauges (`.sgw-meter`) n'avaient aucune hauteur et restaient invisibles (Activité, Auto-Ban) ; elles s'affichent désormais.
- Archive : un fichier vide parasite (`action,,ignoreregex`) présent à la racine des archives 0.4.27 à 0.4.29 est retiré.
- Pas de changement de règles Apache : **aucun réenregistrement nécessaire**.
- Tests : 240 (12 nouveaux, sur des sorties enregistrées de `ipset`, `iptables`, d'une base et d'un journal Fail2ban).

# V0.4.29 — Exceptions WordPress du filtre paranoïaque fermées (2026-12-11)

- **Trou fermé** : Fail2ban lit la requête brute, Apache la normalise. `GET /wp-json/../.env` (ou `%2e%2e`, ou `/wp-admin/admin-ajax.php/../../wp-config.php`) était bloqué en 403 puis ignoré par l'exception WordPress, donc jamais compté. Même chose pour une attaque collée à une URL d'exception (`/wp-json/x?id=1%27…`).
- **`_wpsafe`** : l'exception ne vaut que pour une requête propre — pas de `..`, `%2e`, guillemets, `< > ( ) ; | \` $`, octet nul, ni `union`, `select`, `sleep`, `benchmark`, `concat`, `php:`, `/etc/`, `base64` ; caractères admis : lettres, chiffres, `. ~ / ? & = % , : + @ [ ] -`.
- **`_users`** : la liste des comptes reste comptée quelle que soit la casse (`/wp-json/WP/V2/USERS`, que WordPress accepte) ou un `/` en trop.
- `%%` dans le filtre : `%` échappé pour l'interpolation de Fail2ban ; filtre vérifié comme Fail2ban le lit (ConfigParser, `%(…)s`).
- Tests : 7 requêtes WordPress ordinaires toujours ignorées ; 18 contournements désormais comptés ; Referer et User-Agent forgés sans effet.
- Pas de changement de règles : **aucun réenregistrement nécessaire**. Recopier l'étape 5 si le filtre paranoïaque est installé.

# V0.4.28 — Filtre paranoïaque (2026-12-11)

- **Auto-Ban paranoïaque** : filtre repris de la configuration en production (`.*?` avant la ligne de requête au lieu de `\[[^\]]*\]`, plus tolérant au traitement de la date par Fail2ban). Adaptation : `<IP4>` au lieu de `<HOST>`, l'action `smallguard8g` ne bannissant que l'IPv4 ; `datepattern` conservé.
  - Sûr malgré `.*?` : Apache échappe les guillemets du Referer et du User-Agent (`\"`) et `HTTP/[0-9.]+"` refuse la barre oblique inverse ; une fausse ligne de requête dans ces champs ne déclenche pas les exceptions WordPress (testé sur trois variantes).
- Pas de changement de règles : **aucun réenregistrement nécessaire**. Filtre à recopier depuis l'étape 5 de l'onglet Auto-Ban s'il est déjà installé.

# V0.4.27 — Détail des blocages (2026-12-10)

- **Texte détecté** : chaque règle de blocage pose `E=SG_MATCH:%0`, le texte qui a rempli la dernière condition (par ex. `Scan` dans « NetScanner » pour `8G-UA-011`, `UNION select` pour une injection décodée). Vide pour une règle négative (Host non autorisé, User-Agent absent). Vérifié sur Apache 2.4.58, conditions `expr` comprises.
- **Journal** : deux champs en fin de ligne, `|"texte détecté"|"User-Agent"` ; guillemets, barres obliques inverses et caractères de contrôle échappés par Apache, `|` sans effet sur la lecture. Ni requête complète, ni cookie, ni corps POST.
- **Panneau « Détails du blocage »** : lignes « Élément détecté » et « User-Agent » ; le texte est surligné dans le User-Agent (règles de robots) ou dans le chemin. Blocages antérieurs : « non enregistré ».
- **Fail2ban** : le filtre de l'onglet Auto-Ban accepte les deux formats (`403(?:\|.*)?$`). Un filtre installé avant se termine par `\|403$` et **ne reconnaît plus les nouveaux blocages** : l'onglet Auto-Ban affiche une alerte rouge tant que `/etc/fail2ban/filter.d/smallguard8g.conf` n'est pas remplacé (étape 1, puis `sudo fail2ban-client reload smallguard8g`). Aucun fichier Fail2ban n'est modifié automatiquement.
- **Réenregistrement nécessaire** pour enregistrer les nouveaux champs : les domaines générés avant 0.4.27 passent « à réenregistrer ».
- Tests : 228 (15 nouveaux, dont Apache réel et filtre Fail2ban sur les deux formats et sur un User-Agent piégé).

# V0.4.26 — Cache navigateur (2026-12-09)

- **Nouvelle option « Cache navigateur des fichiers statiques »** (`static_cache`, nouveau groupe Performance, désactivée par défaut) : `Header set Cache-Control "public, max-age=31536000"` (mod_headers).
  - Extensions : images (avif, webp, jpg, png, svg, ico…), polices (woff, woff2, ttf, otf, eot), css, js, mjs, audio et vidéo.
  - Conditions : réponse 200 ou 304 ; aucun `Cache-Control` déjà présent (`expr=-z resp('Cache-Control')`). Une 404 d'image n'est jamais mise en cache.
  - Jamais PHP, HTML, JSON, XML, documents ni archives : paniers, comptes et API restent à jour.
  - Priorité au site : un `Cache-Control` envoyé par PHP, posé par `mod_expires` ou par `Header set` dans `.htaccess` est conservé.
- **Portée avec HestiaCP** : en Nginx + Apache, Nginx sert déjà les extensions de `PROXY_EXT` avec `expires max` (templates `default` et `caching`). L'option couvre ce qui atteint Apache : extension hors de cette liste, ressource produite par un script, serveur Apache seul. Les ressources tierces relevées par Lighthouse ne sont pas concernées. Limite ajoutée à l'onglet Informations.
- Pas de changement pour les domaines existants : **aucun réenregistrement nécessaire**.
- Tests : 213 (5 nouveaux, dont Apache réel : 200, 304, 404, HTML, JSON, PDF, proxy PHP, `mod_expires` et `Header set` en `.htaccess`).

# V0.4.25 — Option phpMyAdmin (2026-12-09)

- **Nouvelle option « phpMyAdmin et phpPgAdmin »** (`block_pma`, groupe Serveur, désactivée par défaut, réglage par domaine) : règle `SG-PMA`, 403 journalisée dans Activité.
  - HestiaCP sert phpMyAdmin sur tous les domaines : `Alias /<DB_PMA_ALIAS> /usr/share/phpmyadmin` dans `/etc/apache2/conf.d/phpmyadmin.inc`, inclus par chaque VirtualHost (`IncludeOptional /etc/apache2/conf.d/*.inc`). L'accès par l'IP du serveur renvoie déjà une 404 (Nginx `unassigned.inc`).
  - Chemins refusés : `/phpmyadmin` (toujours), l'alias de `hestia.conf` (`DB_PMA_ALIAS`) et ceux des directives `Alias` de `phpmyadmin.inc` ; `phppgadmin` et `DB_PGA_ALIAS` si `phppgadmin.inc` existe. Insensible à la casse, `//` et `%70` compris ; `/phpmyadmin-docs/` reste servi.
  - mod_rewrite (VirtualHost) passe avant mod_alias : PHP et `hestia-sso.php` ne sont jamais exécutés.
  - Les alias bloqués sont inscrits dans l'en-tête (`SG8G_DB_ALIASES`) : un alias changé dans HestiaCP fait passer le domaine « à réenregistrer » (« alias phpMyAdmin modifié »).
  - Avertissement sur le domaine qui sert le panneau : le bouton phpMyAdmin de HestiaCP ouvre `https://<hôte du panneau>/<alias>/`.
  - Alias accepté : `a-z 0-9 . _ -`, sinon l'enregistrement est refusé avec un message.
- **Constat** : `8G-URI-035` (8G d'origine, actif par défaut) refuse déjà `/dbadmin/` et `/mysqladmin/`. Un alias phpMyAdmin de ce nom est bloqué sur tous les domaines protégés, y compris celui du panneau : préférer un autre nom. Note ajoutée à l'onglet Informations.
- Le comptage de la jail Auto-Ban paranoïaque inclut ces 403 ; la jail des signatures sûres n'est pas modifiée.
- Pas de changement pour les domaines existants : **aucun réenregistrement nécessaire**.
- Tests : 208 (16 nouveaux, dont Apache réel avec un VirtualHost organisé comme HestiaCP).

# V0.4.24 — Auto-Ban paranoïaque (2026-12-08)

- **Onglet Auto-Ban, nouvelle étape 5 « Auto-Ban paranoïaque » (facultative, jail désactivée par défaut)** : filtre `smallguard8g-paranoid` et jail du même nom sur `/var/log/apache2/domains/*.log`. Tout 403 est compté, quelle que soit la méthode ou la version HTTP : blocages SmallGuard (8G compris), `.htaccess`, applications. Cinq 403 en dix minutes : une heure de ban, chaîne `SG8GPARA` du pare-feu HestiaCP.
  - Le code 503 n'est pas compté : il vient d'une surcharge ou d'une maintenance et bannirait de vrais visiteurs.
  - Les 403 ordinaires de WordPress sont ignorés (jeton `admin-ajax` expiré, API REST et `rest_route` hors connexion), sauf la liste des comptes `wp/v2/users`, signe d'énumération.
  - Expressions ancrées sur la ligne de requête : un User-Agent forgé contenant `/wp-admin/admin-ajax.php` ne permet pas d'échapper au ban (cas testé).
  - Étapes suivantes renumérotées (vérification, activation, désactivation et débannissement couvrent les trois jails).
- Les jails sont indépendantes : chacune compte ses propres événements. Le mode paranoïaque complète la jail des signatures sûres, qui bannit plus vite sur les attaques nettes.
- Pas de changement de règles Apache : **aucun réenregistrement nécessaire** depuis la 0.4.23.
- Tests : 192.

# V0.4.23 — Revue avant diffusion publique (2026-12-07)

- **Licence et dépôt public** : SmallGuard 8G pour HestiaCP passe sous **GPL-3.0-or-later** (`LICENSE`, en-têtes `SPDX-License-Identifier` dans les sources ; `app/8g.rules` reste intact). Ajout de `README.md` (anglais, pour la communauté), `README.fr.md` (documentation française détaillée), `CONTRIBUTING.md`, `SECURITY.md`, modèles de tickets (faux positif, bug) et de pull request, captures dans `docs/screenshots/`. Intégration continue sous Python 3.9 et 3.12.
- **HestiaCP** :
  - la journalisation est entourée de `<IfFile "/var/log/smallguard8g">` : une sauvegarde HestiaCP restaurée sur un serveur sans SmallGuard, ou un répertoire de journaux supprimé, n'empêche plus Apache de démarrer (le filtrage reste actif) ;
  - l'installateur exige Apache 2.4.34 ou plus récent (`<IfFile>`) ;
  - compatibilité vérifiée avec Python 3.9 (Debian 11) à 3.13.
- **Contournements trouvés par Wapiti 3 et corrigés** :
  - `SG-XSS` : gestionnaire d'événement séparé par un `/` encodé (`<body%2Fonpageshow=…>`, `unescape()` garde `%2F`) ; sortie d'attribut sans `<` (`" onfocus="alert(1)`), reconnue seulement si le gestionnaire est suivi d'un appel de fonction ;
  - `SG-RCE` : `;env;`, `&&env`, saut de ligne, `` `sleep 60` ``, `;sleep 60;`, `|sleep 60;`, `&ping -n 25 …&`, `=&set&` (« set » seulement après `&&` ou en tête de valeur : « jeu ; set de 3 » reste servi) ;
  - `SG-WRAPPER` : `data:;base64,` sans barres obliques.
- **Banc comparatif** (Apache 2.4.58 réel, application PHP volontairement vulnérable) : sans protection, SmallGuard par défaut, SmallGuard complet, ModSecurity + OWASP CRS 3.3.5 PL1, SmallGuard + CRS. SmallGuard par défaut : 217/223 attaques, aucun faux positif sur 156 requêtes légitimes, +0,35 ms avec paramètres ; CRS : 138/223, 7 faux positifs, +1,5 ms, mais couvre les corps POST (4/4, SmallGuard 0/4). Résultats et réserves dans le README.
- **Outils offensifs** : sqlmap 1.10 (GET 0/2 injectable avec SmallGuard), Wapiti 3 (restent l'injection SQL en POST et une injection HTML sans script), Nikto 2.6 (11 constats contre 18).
- **Design** : tous les onglets contrôlés en clair et Dark de 320 à 1 440 px, sans défilement horizontal ni erreur JavaScript ; zone cliquable de « Gestion des journaux » agrandie.
- Onglet Informations : chiffres et outils mis à jour.
- **Réenregistrement demandé** pour les configurations antérieures à 0.4.23.
- Tests : 191 (6 nouveaux).

# V0.4.22 — Activité par domaine et nouvelles protections (2026-12-07)

- **Activité par domaine.**
  - L'onglet Activité montre par défaut le domaine sélectionné : graphique 24 h, blocages, IP distinctes, signatures, top des signatures et journal. La colonne Domaine et le filtre Domaine disparaissent dans cette vue ; « Préparer une exception » est disponible sur chaque ligne.
  - Un sélecteur passe à **Tous les domaines** : vue précédente, avec les **domaines les plus ciblés** (un clic ouvre la vue du domaine).
  - Avec un seul domaine sur le serveur, pas de sélecteur. Le bandeau de l'onglet Protection reste global et l'indique (« tous domaines »).
  - Moteur : `stats --domain` (même passage unique sur les journaux, domaine validé) et nouveau compteur `unique_rules`.
- **Protections ajoutées** (sondes réelles rejouées sur Apache) :
  - règles WordPress appliquées aussi en **sous-dossier** (`/blog/xmlrpc.php`, `/blog/wp-admin/install.php`, uploads, sauvegardes) ;
  - `SG-WP-USERS` : liste des comptes via `/wp-json/wp/v2/users` ou `?rest_route=/wp/v2/users` (aussi encodé) refusée **sans cookie de session WordPress**. Gutenberg, qui l'appelle une fois connecté, reste servi. Règle le point C4 laissé ouvert ;
  - `SG-WP-INFO` : `/readme.html` et `wlwmanifest.xml` (version WordPress exposée) ;
  - `SG-PLATFORM` (dans « Scanners, sondes et wrappers PHP ») : Spring actuator, Solr, Tomcat manager, Jenkins, routeurs (boaform, GPON), VPN Cisco, Laravel Ignition, `_profiler/phpinfo`, `app_dev.php`, Druid, Nacos. Chemins précis uniquement : une page `/actuator/`, `/jenkins/` ou `/manager/` reste servie. Ajoutée à l'Auto-Ban ;
  - `SG-LEAK` : `.bash_history`, `.zsh_history`, `.mysql_history`, `.psql_history`, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `Dockerfile` ;
  - option facultative **User-Agent absent** (`empty_ua`, désactivée par défaut, `/.well-known/` exclu).
- **Faux positif corrigé : `8G-QS-039` désactivée par défaut.** Elle cherche « wget » n'importe où dans les paramètres : un jeton base64 de paiement sur environ 15 000 était bloqué (trouvé par le fuzzing, 36 cas sur 600 000 jetons simulés). `SG-RCE` reprend ses mots en tant que mots entiers (`wget`, `phpinfo`, `sp_executesql`, `wp_insert_user`, noms de webshells, `pass=shell`). Pour un domaine à réenregistrer, la désactivation est pré-cochée avec un message.
- **Vérification** :
  - corpus Apache réel porté à 209 attaques et 148 requêtes légitimes (dont `/actuator/`, `/jenkins/`, `/docs/readme.html`, API REST des articles, WordPress en sous-dossier) : 207/209 par défaut, 208/209 avec toutes les options, aucun faux positif ;
  - fuzzing : jetons aléatoires sur Apache réel sans blocage, et 900 000 jetons simulés sur toutes les signatures de paramètres : 4 blocages (`8G-QS-038`, mot « fgets »), soit environ 1 sur 225 000 ;
  - vitesse : surcoût par défaut inchangé (≈ 0,2 ms sans paramètres, 0,4 ms avec).
- **Réenregistrement demandé** pour les configurations antérieures à 0.4.22.
- Tests : 185 (13 nouveaux).

# V0.4.21 — Réglages uniques et listes SmallGuard Lite (2026-11-24)

- **Profils supprimés.** Un seul jeu de réglages pour tous les domaines.
  - Les règles WordPress et PrestaShop ne visent que les chemins de ces CMS (`/wp-content/uploads/*.php`, `/xmlrpc.php`, `/config/settings.inc.php`…) : sur un autre site, aucune visite légitime n'y passe. Elles sont regroupées dans une option unique **Protections WordPress et PrestaShop** (`cms`), active par défaut.
  - `wp_internal_php` (accès direct à `wp-includes`) reste séparée et désactivée par défaut (Multisite).
  - `SG-PS-PRIVATE` est resserrée pour tous les sites : `src/` et `install/` limités aux sous-dossiers PrestaShop (`src/Adapter|Core|PrestaShopBundle`, `install/index.php`, `sandbox`, `controllers`…). Une page `/install/` ou un `/src/app.js` d'un autre site restent servis.
  - Code retiré : dictionnaire `PROFILES`, signatures désactivées par profil, listes `sgWpOnly`/`sgPsOnly`, sélecteur de profil et son JavaScript, styles associés, option `--profile` de la ligne de commande, en-tête `SG8G_PROFILE`.
  - Migration : une configuration à profil est relue une dernière fois ; ses options WordPress ou PrestaShop deviennent `cms`. Un ancien domaine générique se voit proposer `cms` pré-coché. Tous les domaines passent « À réenregistrer ».
- **Listes SmallGuard Lite.**
  - `SG-SCANNER` ajoute les robots de reconnaissance CensysInspect, InternetMeasurement, LeakIX (l9scan), CriminalIP, masscan, BinaryEdge et Expanse (Palo Alto). zgrab y figurait déjà ; ces robots alimentent aussi l'Auto-Ban.
  - `SG-LEAK` ajoute les clés privées : `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` (et `.pub`), `.ppk`, `.p12`, `.pfx`, `.kdbx`. `.pem` et `.key` restent servis (certificats publics, présentations Keynote).
  - Les PHP suspects de la liste (`adminer.php`, `wso.php`, `wsoo.php`, `shell.php`, `shellerr.php`, y compris en sous-dossier) étaient déjà bloqués : vérifié sur Apache réel.
- **Vérification** (Apache 2.4.58 réel) :
  - corpus porté à 189 attaques et 138 requêtes légitimes, dont des chemins voisins d'autres sites (`/install/`, `/src/app.js`, `/download/notice.pdf`, `/certificat.pem`, `/author/jean/`) ;
  - 187/189 bloquées par défaut, 188/189 avec toutes les options, aucun faux positif. Restent volontairement servis `server-status` et l'accès direct à `wp-includes` (option) ;
  - fuzzing : 40 000 jetons aléatoires, aucun blocage ;
  - vitesse : les règles CMS ajoutent moins de 0,02 ms (dans le bruit de mesure) ; mémoire inchangée (≈ 0,4 Mo par vhost).
- Onglet Informations, README et tests mis à jour. **Réenregistrement demandé** pour les configurations antérieures à 0.4.21.
- Tests : 172 (6 nouveaux ; tests propres aux profils réécrits).

# V0.4.20 — Raccourcis HestiaCP, Auto-Ban, couverture et vitesse vérifiées (2026-11-23)

- **Raccourcis HestiaCP** : un bouclier sur chaque ligne de **Web** et un bouton sur la page d'édition d'un domaine ouvrent SmallGuard directement sur ce domaine, avec son état (vert protégé, orange à réenregistrer, gris non protégé). Pour l’administrateur uniquement, hors mode « se connecter en tant que », comme le panneau ; les noms de domaine sont validés et aucun `innerHTML` n'est utilisé. Le crochet n'interroge le moteur que sur ces deux pages, pour le seul compte affiché (`v-smallguard8g domains --user`).
- **Auto-Ban** :
  - la jail `smallguard8g` couvre toutes les signatures SmallGuard sans faux positif connu (fuites, sauvegardes, uploads, installateur, wrappers, SQL, PHP, commandes, fichiers système, SSTI, SSRF, CRLF, scanners). Les signatures 8G, XSS et d'encodage restent exclues ;
  - nouvelle étape « Force brute sur les connexions » : filtre et jail `smallguard8g-login` (WordPress `wp-login.php` et back-office PrestaShop, échec = POST répondu 200), 6 échecs / 5 min, 30 min de bannissement, désactivée par défaut ;
  - filtres validés par émulation de fail2ban sur le vrai `blocked.log` des tests (6 722 lignes SQLi retenues, aucune ligne 8G) et sur 20 lignes de connexion (succès 302 ignorés).
- **Couverture** (audit Apache réel, 164 attaques, 125 requêtes légitimes, quatre configurations) :
  - `SG-WRAPPER` ajoute `php://` et `data://` : `php://filter`, `php://input` et `data://` encodés passaient avec les réglages par défaut ;
  - `SG-SSRF` reconnaît `localhost`, `127.x.x.x`, `0.0.0.0`, `0x7f000001` et `2130706433` après `://`, y compris quand la barre oblique reste encodée `%2F` (le `\b` échouait après le `F`) ;
  - `SG-LFI` couvre toute remontée `../` ou `..\` (auparavant `../../` seulement) ;
  - `SG-LEAK` ajoute `.ssh/`, `.idea/` et `.vscode/` (Nginx de HestiaCP refuse déjà les fichiers cachés ; protection utile sans Nginx) ;
  - résultat avec les réglages par défaut : 159/164 (WordPress), 157/164 (PrestaShop), 154/164 (générique). Les cas restants sont volontaires : `server-status` (contrôle d'accès de `mod_status`), accès direct à `wp-includes` (facultatif, Multisite) et règles du CMS d'un autre profil.
- **Faux positif corrigé** : `8G-QS-019` est désactivée par défaut. Elle bloquait toute recherche contenant « ... » et environ un jeton base64/HMAC sur 600 contenant `///` (signatures de retour de paiement), encodé ou non. `SG-LFI` reprend sa seule partie utile, la remontée. Vérifié sur 40 000 jetons aléatoires (base64, base64url, hex, JWT, HMAC ; bruts et encodés) : aucun blocage, contre 2 avec l'ancien réglage. Pour un domaine à réenregistrer, le panneau pré-coche la désactivation avec un message ; elle reste réactivable.
- **Vitesse** (Apache réel, `ab`, keep-alive) :
  - Apache Decode : le pré-filtre qui fusionnait les 40 signatures en une seule expression coûtait environ 1 ms par requête encodée (PCRE perd ses optimisations de départ sur une alternance de motifs `.*`). Il est retiré, le saut « pas de `%` » est conservé : 1,44 ms → 0,55 ms de surcoût sur une requête encodée avec toutes les options ;
  - groupe 8G des paramètres sauté d'un seul test quand la requête n'a pas de paramètres ;
  - fusionner les pré-filtres 8G a été mesuré et rejeté (5 fois plus lent) ; le pré-filtre unique des injections aussi (aucun gain) ;
  - surcoût final : 0,15 ms sans paramètres, 0,35 à 0,4 ms avec, réglages WordPress par défaut. Mémoire : environ 0,4 Mo par vhost protégé, partagé entre processus Apache.
- **Onglet Informations** (lecture seule) : limites du pare-feu (corps POST, fichiers servis par Nginx, port 8083, robots déguisés, logique applicative, Auto-Ban IPv4, mémoire), rappel que les évolutions et corrections ne sont publiées que sur le dépôt officiel Phenix Info, et tableau des tests, fuzzing et mesures de la version. Tableau empilé sur mobile, sans défilement de 320 à 1 440 px, thèmes clair et Dark.
- **Dépôt git** : `.gitignore`, `.gitattributes` (fins de ligne LF, nécessaires à `SHA256SUMS` et aux scripts) et intégration continue GitHub Actions (tests, syntaxes PHP/JS/Bash, sommes de contrôle).
- **Réenregistrement demandé** pour les configurations antérieures à 0.4.20 (règles élargies, `8G-QS-019`).
- Tests : 165 (12 nouveaux).

# V0.4.19 — Passe design (2026-11-23)

Méthode ui-unslop : chaque traitement visuel conservé encode une information, une interaction ou une règle HestiaCP. Aucun changement Apache ni de champ POST.

- **Liste des domaines selon leur nombre** : aucune liste pour un seul domaine (la colonne vide disparaît, l'éditeur prend toute la largeur), une rangée compacte de 2 à 8 domaines au-dessus de l'éditeur, une colonne avec recherche et filtres au-delà, qui reste visible au défilement (`position: sticky`). Chaque domaine porte un point d'état et ses blocages sur 24 h ; plus d'avatar à initiale.
- **Éditeur unique** : une carte par domaine au lieu de 6 à 8 cartes. Le nom, l'état et l'interrupteur « Protection » sont sur la même ligne, l'interrupteur aligné à droite (il passait sous le titre et flottait au milieu). Les options sont rangées en sections (titre et description à gauche, interrupteurs à droite sur deux colonnes) : plus de hauteurs à égaliser ni de trous dans la grille. Réglages avancés et barre d'enregistrement deviennent le pied de l'éditeur.
- **Bandeau de synthèse** : un seul encadré à quatre chiffres au lieu de quatre cartes. Les jauges, qui doublaient « 1 / 1 », sont retirées.
- **Pastilles retirées** :
  - « Phenix Info », « 403 », « Redondant » sur les groupes : la provenance et le statut passent dans les descriptions ;
  - « Recommandé » et « Multisite : vérifier » deviennent un repère texte coloré sur la ligne de l'option ;
  - les comptes du catalogue passent en texte simple.
- **En-tête** : plus d'icône dans un carré coloré, version en métadonnée simple. « Moteur prêt » n'apparaît plus quand tout va bien ; seul « Moteur indisponible » s'affiche.
- **Cartes** : bordure seule, sans ombre ajoutée.
- **Responsive** : vérifié sans défilement horizontal de 320 à 1440 px, sur les trois modes de liste et les deux thèmes. Synthèse en 2 × 2 et sections empilées sur mobile. Un débordement de 48 px venait des libellés pour lecteurs d'écran du tableau des exceptions, positionnés hors de leur zone défilante : corrigé.
- Code mort retiré : styles `sgw-kpi*`, `sgw-mark`, `sgw-avatar`, `sgw-option-grid`, `is-quiet`, `sgw-inline-alert`, `sgw-tags`.

# V0.4.18 — Injections renforcées par défaut, comptes réels (2026-11-23)

- **Injections renforcées actives par défaut** (tous profils). Vérifié avec sqlmap 1.10 sur l'application vulnérable de test : avec les réglages par défaut, plus aucune injection détectée (numérique et chaîne, `--level 5 --risk 3`, tampers, tentative d'extraction). Avant, la table `users` était extraite. Batterie : 30/30 attaques bloquées, 0 faux positif sur 37 requêtes légitimes.
- **Domaines existants** : un domaine déjà protégé garde ses options enregistrées. Pour un domaine « À réenregistrer », le panneau pré-coche les protections devenues actives par défaut depuis la version de son fichier, avec un message. Ces protections sont Scanners et wrappers PHP et Installateur WordPress (0.4.16), Masquer X-Powered-By (0.4.17) et Injections renforcées (0.4.18). Enregistrer suffit, chaque case reste décochable. Réenregistrement demandé pour les configurations antérieures à 0.4.18.
- **Comptes réels** :
  - en-tête du panneau : « 8G v1.5 + Firewall Rules by SmallGuard · 160 règles (121 signatures 8G, 39 SmallGuard) » au lieu de « 121 signatures » ;
  - carte du domaine : nombre de règles actives selon ses options, groupes exclus et signatures désactivées ;
  - interrupteur renommé « Protection » (8G + SmallGuard) ; indication du profil générique sans chiffre figé.

# V0.4.17 — En-têtes fiables, catalogue complet (2026-11-23)

- **Correctif en-têtes** (présent depuis les premières versions) : `Header always setifempty` ne voit pas les en-têtes envoyés par PHP (PHP-FPM, proxy) et ajoutait un doublon. Deux `X-Frame-Options` différents font ignorer ou rabattre la protection par le navigateur, et deux `Referrer-Policy` peuvent remplacer la valeur plus stricte de l'application. Les en-têtes sont désormais posés par `Header always set NOM "valeur" "expr=-z resp('NOM')"`. Vérifié sur Apache réel derrière un proxy PHP : en-tête de PHP conservé seul, `Header always set` d'un `.htaccess` prioritaire, en-tête ajouté sinon (pages d'erreur comprises).
- **Masquer X-Powered-By** (`hide_powered_by`, actif par défaut) : `Header unset` et `Header always unset`. Seul `always` ne retire pas l'en-tête envoyé par PHP.
- **Permissions-Policy** (`permissions_policy`, facultatif) : `camera=(), microphone=(), usb=(), geolocation=(self), browsing-topics=()`. `payment` n'est jamais restreint (Stripe, Apple Pay) ; la géolocalisation reste permise au site (localisateurs de magasins).
- **Catalogue complet** : l'onglet affiche, après les 121 signatures 8G, les règles SmallGuard par famille (Firewall Rules by SmallGuard, Robots IA, Fichiers et secrets, WordPress et PrestaShop, Serveur, En-têtes et directives). Chaque règle indique sa source, l'option qui l'active, son état sur le domaine sélectionné et l'expression Apache, extraite de la configuration réellement générée (`rules_catalogue`). Les expressions longues sont repliées. Les entrées sans signature (`HDR-*`, `APACHE-DECODE`) ne sont pas proposées pour les exceptions.
- Panneau : cartes En-têtes et Serveur en pleine largeur ; Fichiers et Robots IA restent par paire de même hauteur.
- **Réenregistrement demandé** pour les configurations antérieures à 0.4.17 : correctif des en-têtes, règles SmallGuard par défaut et `X-Powered-By`.

# V0.4.16 — Firewall Rules by SmallGuard et Apache Decode (2026-11-23)

- Nouvelle carte **Firewall Rules by SmallGuard** (règles Phenix Info), pour tous les profils :
  - **Scanners et wrappers PHP** (`sg_core`, **actif par défaut**) :
    - `SG-SCANNER` : Nuclei, ffuf, zgrab, gobuster, feroxbuster, wfuzz, Acunetix, Netsparker, WhatWeb, commix, XSStrike, dalfox, JoomScan, droopescan, CMSmap… et charges Log4Shell dans le User-Agent. Qualys, Nessus et OpenVAS volontairement absents (scans PCI) ;
    - `SG-WRAPPER` : `expect://`, `phar://`, `zip://`, `glob://`, `ssh2.*://`, `rar://`, `ogg://`, `compress.*://`, en clair et encodés.
  - **Injections renforcées** (`sg_injections`, désactivé par défaut), sur les paramètres décodés comme PHP les lit : `SG-SQLI`, `SG-XSS`, `SG-RCE`, `SG-PHP` (code et objets sérialisés), `SG-LFI`, `SG-SSTI` (dont `${jndi:`), `SG-SSRF` (métadonnées cloud, gopher), `SG-CRLF`.
  - **Apache Decode** (`apache_decode`, désactivé par défaut) : les signatures 8G des paramètres sont rejouées après décodage (`unescape()` d'Apache), seulement quand la requête contient un `%`, derrière un pré-filtre unique. `%70assthru` ou `allow%5Furl%5Finclude` ne passent plus. `8G-QS-001`, `002` et `007` restent sur le texte brut : décodées, elles bloqueraient `<`, `>` ou les longs paramètres légitimes.
  - `SG-ENCODING` (avec l'une des deux options décodées) : un `%` invalide, `%zz` ou `%00` fait renvoyer une chaîne vide à `unescape()`, ce qui désactiverait toutes les règles décodées ; la requête est refusée.
  - `unescape()` garde `%2F` encodé : les règles décodées acceptent `/` comme `%2f`.
- `SG-SQLI` durci après tests sqlmap 1.10 : comparaisons booléennes (`and 4115=4115`, `|| 1=1`, `not between`), sous-requêtes `(select`, `case when`, commentaires servant d'espaces (`/**/`, `--…`, `#…`), mots-clés MySQL versionnés (`/*!50000`), requêtes empilées, `order by n--`, fonctions d'erreur et de temporisation (`randomblob`, `convert(int`, `cast(… as`), tables système (`sqlite_master`, `mysql.user`, `pg_catalog`).
- Tests offensifs sur application PHP volontairement vulnérable (SQLite), derrière Apache :
  - sqlmap, réglages par défaut : injection exploitée, table `users` extraite ; avec toutes les options : aucune injection détectée, y compris `--level 5 --risk 3` et 6 combinaisons de tampers (space2comment, randomcase, between, charencode, equaltolike, symboliclogical, space2dash, versionedkeywords, randomcomments, apostrophenullencode, space2plus, greatest, chardoubleencode) ;
  - Nikto 2.6.1 : plus aucune faille applicative remontée derrière le pare-feu ; restent des remarques d'en-têtes (CSP, Permissions-Policy, HSTS, `X-Powered-By`) et de versions.
- Recommandations de la revue :
  - `SG-SOURCE` (Fichiers sensibles) : `.tpl`, `.twig`, `.latte`, `.neon`, `.dist` servis en texte ;
  - WordPress **Installateur** (`wp_install`, actif par défaut, `SG-WP-INSTALL`) : `wp-admin/install.php` et `setup-config.php`.
- Validation sur Apache 2.4 réel, toutes options : 30/30 attaques de la batterie v0.4.16 bloquées (11/30 avec les réglages par défaut) et 69/72 sur la batterie v0.4.15. Les 3 restantes sont attendues : `..%2f` rejeté par Apache (404), inclusion distante non bloquée volontairement, Log4Shell désormais couvert. 0 faux positif sur 37 + 30 requêtes légitimes, encodées comme par un navigateur.
- Panneau : cartes CMS et SmallGuard en pleine largeur sur deux colonnes (`.is-wide`).
- Configurations 0.4.11 et ultérieures toujours valides : réenregistrer un domaine pour recevoir les nouvelles règles par défaut.

# V0.4.15 — Robots IA (2026-11-23)

- Deux options **Robots IA**, disponibles pour tous les profils, indépendantes et **désactivées par défaut** :
  - **Entraînement et collecte** (`ai_bots`, `SG-AI-BOT`, 403) : Ultimate AI Block List v1.8 20260105 (Perishable Press, section Apache), 22 groupes et 422 motifs repris à l'identique. Les robots de recherche et d'assistant IA sont exclus de cette option, ce qui garde le site cité dans les réponses IA.
  - **Recherche et assistants** (`ai_search`, `SG-AI-SEARCH`, 403) : 12 robots documentés par OpenAI, Anthropic, Perplexity, Mistral, Amazon, DuckDuckGo et Meta comme index de recherche ou lecture à la demande, non utilisés pour l'entraînement.
- Motifs retirés de la liste, car ils touchent des visiteurs ou des services utiles (vérifié sur des User-Agents réels) :
  - navigateurs Quark et WeChat PC ;
  - aperçus de liens Facebook, Messenger et iMessage (`FacebookExternalHit`) ;
  - moteur de recherche Apple (`Applebot`) ;
  - CloudFront et Route 53 (`Amazon`, remplacé par `Amazonbot`) ;
  - sondes Azure, Hetzner, OVHcloud et Traefik ;
  - Klaviyo (flux produits e-commerce).
- Gardes :
  - `robots.txt` et `/.well-known/` (ACME) toujours servis ;
  - boucle interne WordPress (`WordPress/…`) épargnée : son User-Agent contient l'URL du site, et les motifs courts `ai.` / `ai-` bloquaient le cron et la santé du site sur des domaines comme `restaurant-thai.fr` ou `bonsai-shop.fr`.
- Pas d'Auto-Ban pour `SG-AI-*` : un blocage par User-Agent ne justifie pas un bannissement d'IP sur des plages cloud partagées.
- Panneau : carte « Robots IA » à deux interrupteurs ; règles du CMS en pleine largeur juste sous le profil, puis cartes par paires de même hauteur (Fichiers / Robots IA, En-têtes / Serveur).
- Indicateur « Configurations Apache » aligné sur « Domaines protégés » : nombre à jour sur domaines protégés, jauge, ligne d'état (domaines à réenregistrer en orange, version du générateur).
- Configurations existantes inchangées : aucun réenregistrement nécessaire, sauf pour activer ces options.

# V0.4.14 — Refonte du panneau « Pro » (2026-11-23)

- Interface redessinée, fidèle aux conventions HestiaCP : barre d'outils retour / Enregistrer, largeur alignée sur le conteneur HestiaCP (1024 px).
- Thème **Dark** HestiaCP pris en charge : thème détecté comme HestiaCP (`userTheme`, sinon `THEME`), palette et variables du thème officiel ; thème clair inchangé pour les autres thèmes.
- Protection : liste des domaines (recherche, filtres, blocages 24 h), interrupteurs accessibles, profil en boutons radio, options groupées (Fichiers, En-têtes, CMS, Serveur marqué « Redondant »), exceptions et signatures désactivées éditées ligne par ligne, compteur de modifications et avertissement avant retrait de la protection.
- Activité : histogramme 24 h, top 5 des signatures filtrable, panneau latéral de détails (dialogue natif) à la place de la fenêtre centrée.
- Auto-Ban : guide pas à pas, prérequis mémorisés localement, bloc terminal et retour « Copié ». Commandes Fail2ban inchangées.
- Nouvelle commande en lecture seule `v-smallguard8g stats --hours 24` (une lecture du journal, rotations comprises) ; son absence ne bloque pas le panneau.
- Mêmes champs POST et mêmes validations PHP/Python ; aucun `innerHTML`, `fetch` ni ressource externe ; fonctionnement complet sans JavaScript.
- Texte obsolète sur la restriction REST WordPress retiré.
- Mise en page resserrée : cartes de même hauteur par rangée, espacements harmonisés (14 px), barre d'enregistrement en pied de formulaire (non collante), réglages avancés en pleine largeur, plus de défilement interne (liste des domaines, blocs de commandes). Bloc « Architecture » retiré.
- Revue de code et nettoyage :
  - fonction `logs()` texte en double supprimée ; `v-smallguard8g logs` renvoie désormais le JSON de `log_events` (une ligne par événement, ou tableau avec `--json`) ;
  - libellés des signatures centralisés dans `rule_names()` (journal et statistiques) ;
  - `diagnose` allégé (`hosts` pouvait faire échouer tout le diagnostic, note Nginx redondante) ; test mort retiré dans le contrôle des signatures ;
  - boucle de recherche du domaine dédupliquée (`sg8gLookup`) ; indication du profil portée par `data-hint` ;
  - classes CSS et imports de tests inutilisés supprimés ; `REVUE_ET_BENCHMARK.md` (revue v0.4.9 obsolète) retiré.
- Bonnes pratiques HestiaCP : chaque application ou retrait est tracé dans le journal HestiaCP (`v-log-action`, catégorie Web, sans effet bloquant) ; le pont `v-smallguard8g` lance Python en mode isolé (`python3 -I`). Le rechargement Apache reste `apache2ctl configtest` + `systemctl reload` avec retour arrière : `v-restart-web` redémarre le service et peut être différé.
- **Aucun changement des règles Apache** : les configurations 0.4.11 et ultérieures restent à jour, aucun réenregistrement nécessaire.

# V0.4.13 — Onglet Auto-Ban (guide manuel, 2026-11-23)

- Ajout d’un onglet « Auto-Ban » après « Réglages », réservé à l’administrateur HestiaCP.
- Guide prêt à copier pour Fail2ban : filtre du journal SG8G, action pare-feu natif Hestia, jail désactivée par défaut, vérification et activation/désactivation manuelles.
- Bouton de copie local, sans dépendance et sans exécuter de commande.
- Aucun changement de règles Apache, de configuration de domaine, de firewall ou de service pendant la mise à jour.
- Version visible 0.4.13 ; configurations Apache 0.4.11 et ultérieures considérées à jour.

# V0.4.12 — Liens IP AbuseIPDB (2026-11-23)

- L'adresse IP publique est cliquable dans le journal et dans la fenêtre de détails.
- La fiche s'ouvre sur AbuseIPDB dans un nouvel onglet ; aucun appel API ni signalement automatique.
- Les IP privées, réservées et invalides restent sans lien.
- Les domaines déjà générés en V0.4.11 ne demandent pas de réenregistrement : aucune règle Apache ne change.
- Pas de système de ban ajouté à cette version, pour préserver la sécurité et la compatibilité des configurations HestiaCP.

# V0.4.11 — Retrait de la signature cookie (2026-11-23)

- `8G-COOKIE-001` définitivement absente du catalogue et des configurations Apache régénérées.
- Suppression de la case à cocher dédiée et du groupe Cookies dans le panneau.
- Lecture compatible avec les anciennes métadonnées et journaux ; le fichier original 8G v1.5 reste intact (SHA-256).
- Les domaines déjà actifs doivent être réenregistrés pour remplacer leur ancienne configuration Apache.

# V0.4.10 — Suivi des configurations et exclusion cookie (2026-11-23)

- Version unique `app/VERSION` lue par le générateur Python, l'installateur et les scripts PHP du panneau.
- Métadonnée `# SG8G_GENERATOR=0.4.10` inscrite dans chaque inclusion Apache générée.
- Détection des domaines avec ancien générateur ou fichiers HTTP/HTTPS incohérents ; signalement « À réenregistrer » et liste avec liens dans le panneau.
- Exclusion `8G-COOKIE-001` proposée cochée sur les domaines hérités, puis choix explicite conservé aux éditions suivantes.
- Affichage de la version et liens vers Phenix Info et SmallGuard.fr en pied de page.
- Aucun auto-ban IP : les 403 seuls ne constituent pas un signal suffisamment fiable.

## 0.4.9 — Correctifs issus de la revue Opus 5.5 (23/11/2026)

- Bloque une seule fois la requête initiale Apache : les réécritures internes de `.htaccess` et `ErrorDocument` ne réexécutent plus le WAF.
- Journalisation de la vraie méthode et de la signature originale ; rétrocompatibilité des journaux antérieurs.
- `wp_author` corrigé pour les filtres d'administration et les chiffres encodés.
- Retrait de l'option de blocage REST utilisateurs (incompatible avec Gutenberg) ; anciens événements encore lisibles.
- En-têtes HTTP préservés via `Header always setifempty`.
- Pré-filtre groupé 8G avant identification individuelle, sans changer les 122 expressions officielles.
- Exclusions par défaut : `8G-UA-003`, `8G-RH-001`, et `8G-COOKIE-001` pour réduire les faux positifs de cookies de consentement.
- Validation cohérente des exceptions en PHP et Python, avec rejet des chemins `%xx`.
- Cache CSS/JS piloté par une version unique, intégrité complète de l'archive vérifiée avant installation ; logrotate supprimé lors de la désinstallation.
- Nouveaux tests Apache sur un contrôleur frontal et benchmark à trois variantes (statique et réécriture CMS).
- Aucune réapplication automatique des règles aux domaines déjà protégés : enregistrer explicitement leur configuration depuis HestiaCP.

## 0.4.8 — Complément ciblé de protection des fichiers sensibles (23/11/2026)

- Data Leak enrichi sans nouvel interrupteur ni modification du moteur officiel 8G.
- Trois signatures identifiables : `SG-FILE-BACKUP`, `SG-DB-DUMP`, `SG-PROBE`.
- Protection de fichiers secrets supplémentaires (`.aws/credentials`, `.docker/config.json`, `appsettings.json`, `credentials*.json`...).
- Aucun blocage général des extensions métier (`.zip`, `.csv`, `.xlsx`, `.json`, `.xml`, `.txt`) ni réécriture vers PHP.
- Tests Apache et tests de non-régression sur `.well-known`, ressources publiques et sauvegardes.
- Les domaines existants nécessitent une réapplication des règles depuis HestiaCP.

## 0.4.7 — Revue technique et performance (23/11/2026)

- Vérification du projet source avec documentation Apache 2.4 et HestiaCP.
- Lecture inversée performante des journaux non compressés.
- Résilience aux données Base64 invalides dans les configurations existantes.
- Purge des journaux sous verrou ; installation plus stricte et atomique.
- 122 signatures officielles 8G conservées, aucun changement des règles ou profils.
- Tests supplémentaires et benchmark comparatif sur Apache local.

# V0.4.6 — Vérification de l’adresse IP source

- Précise « IP du visiteur » dans les journaux et la fenêtre de détails.
- Diagnostic de `mod_remoteip`, de `RemoteIPHeader` et de la présence de proxys explicitement approuvés.
- Conserve `%a` : Apache journalise l’adresse IP du client après traitement sécurisé de `mod_remoteip`.
- N’utilise jamais directement `X-Real-IP`, `X-Forwarded-For` ou `CF-Connecting-IP` dans le journal, car ces valeurs peuvent être falsifiées si le proxy n’est pas fiable.
- Un test `curl` exécuté sur le VPS affiche légitimement l’IP du VPS ; validation de l’adresse publique requise depuis une connexion extérieure.
- Aucun changement des signatures, de la configuration des domaines ou des données historiques.

# V0.4.5 — Fenêtre de détails des blocages

- Remplace le panneau `<details>` intégré dans les lignes du journal par une fenêtre modale native.
- Une seule modale pour tous les événements, avec date française, domaine, IP, signature, méthode et URL.
- Affiche le lien de préparation d’exception uniquement pour le domaine sélectionné et si autorisé.
- Fermeture via bouton, touche Échap ou clic extérieur ; restitution du focus.
- Toutes les valeurs des requêtes sont affichées avec `textContent`, sans HTML dynamique.
- Aucun changement des règles Apache, de la journalisation ni des paramètres CMS.

# V0.4.4 — Affichage des dates en français

- Affichage des dates des événements au format `JJ/MM/AAAA HH:MM:SS` dans HestiaCP.
- Conservation de l’horodatage original (y compris son décalage horaire) au survol et en attribut `datetime`.
- Aucun changement du stockage, des filtres, des logs CLI ni des règles 8G.
- Test des dates invalides et des décalages horaires.

# V0.4.3 — Filtre URL et clarification Data Leak

- Recherche partielle par chemin URL dans le journal (interface et `logs --url`).
- Filtre URL combinable avec domaine, IP, signature et dates ; entrée validée, sans regex ni paramètres sensibles.
- Data Leak `SG-LEAK` et `SG-BACKUP` déjà actifs par défaut : comportement vérifié par tests Apache.
- Clarification des réponses 404 provenant éventuellement de Nginx, hors du moteur Apache.
- Aucune modification des 122 expressions 8G, ni des protections existantes.
- Libellé de `8G-URI-048` corrigé : la règle cible des noms de scripts PHP, pas une injection SQL.

# V0.4.2 — Correction de journalisation des 403

- Corrige les ID de règles affichés `-` en présence d'une redirection interne ErrorDocument 403.
- Format Apache étendu aux variables REDIRECT_SG_RULE et REDIRECT_REDIRECT_SG_RULE.
- Lecture rétrocompatible des anciens journaux.
- Dans l'interface, les vieux événements sans identifiant ne proposent plus une exception inutilisable.
- Ajout de 4 tests unitaires et du scénario d'ErrorDocument 403 en intégration Apache.
- Aucune modification des 122 signatures 8G et des valeurs par défaut par domaine.

# Historique SmallGuard 8G HestiaCP

## 0.4.1 — 21/11/2026

- Comparaison des deux fichiers `.htaccess` publics avec 8G v1.5 et le module existant.
- Ajout d'une option WordPress désactivée par défaut : quatre protections ciblées pour `wp-admin/includes` et `wp-includes`, avec identification des signatures et exceptions.
- Aucune nouvelle regex large contre POST, REST ou les robots ; aucun ajout de HSTS preload forcé.
- Tests unitaires et HTTP Apache pour distinguer les chemins ciblés des ressources légitimes.

## 0.4.0 — 21/11/2026

- Renforcement des protections Data Leak (configurations, journaux, sauvegardes).
- Renforcement des scripts exécutables en uploads WordPress et PrestaShop.
- Restriction des chemins internes PrestaShop et des répertoires de sauvegardes WordPress.
- Exceptions **exactes** par ID de signature + méthode + chemin, jusqu'à 24 par domaine.
- Désactivation individuelle des signatures 8G, sans retirer le groupe entier.
- Deux signatures génériques à fort risque de faux positifs exclues à la première activation.
- En-têtes Referrer-Policy et X-Frame-Options optionnels, contrôle Host/alias optionnel.
- Diagnostic CLI et panneau de la couverture des VirtualHosts Apache.
- Interface existante SmallGuard : nouveaux contrôles sans framework JavaScript supplémentaire.
- Tests automatisés et tests HTTP réels sur Apache ; benchmark local comparatif.

## 0.3.0 — 21/11/2026

- Moteur 8G v1.5 inclus, 122 signatures individuellement identifiées.
- Interface HestiaCP, journaux, profils, sécurisation de la CLI et des configurations.
