<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/** Onglet Informations : limites, dépôt officiel et vérifications effectuées. Lecture seule. */
if (!isset($sgAdmin) || $sgAdmin !== true) {
    http_response_code(403);
    exit;
}
// Adresse du dépôt officiel : seule ligne à renseigner (vide = mention sans lien).
$sgRepositoryUrl = 'https://github.com/PhenixInfo/smallguard8g-hestiacp';
if (!preg_match('#^https://[a-z0-9.-]+/[A-Za-z0-9._~/-]*$#D', $sgRepositoryUrl)) {
    $sgRepositoryUrl = '';
}

// Limites : ce que le pare-feu ne voit pas, puis ce qui reste à la charge de l'administrateur.
$sgLimits = [
    'Ce que SmallGuard ne filtre pas' => [
        ['Corps des requêtes', 'Les données POST, JSON et XML ne sont pas inspectées : seuls l’URL, les paramètres, les en-têtes et la méthode le sont. Une inspection complète demande ModSecurity.'],
        ['Fichiers servis par Nginx', 'Dans HestiaCP, Nginx sert les fichiers statiques (images, archives) sans passer par Apache : ils ne sont pas filtrés.'],
        ['Panneau HestiaCP', 'Le port 8083 a sa propre pile web : il n’est pas protégé par ce module.'],
        ['Robots déguisés', 'Un robot qui imite le User-Agent d’un navigateur n’est pas reconnu par les listes de robots IA ni de scanners.'],
        ['Contexte applicatif', 'Pas de session, d’authentification ni de logique métier : une faille propre à une extension reste à corriger dans l’extension.'],
    ],
    'Ce qui dépend de votre serveur' => [
        ['Applications maison', 'Les protections WordPress et PrestaShop visent leurs chemins propres. Une application maison qui sert du PHP dans /upload/ ou /download/, ou utilise ?author=N, demande une exception ou la désactivation de l’option.'],
        ['phpMyAdmin', 'HestiaCP sert phpMyAdmin sur tous les domaines. L’option « phpMyAdmin et phpPgAdmin » le ferme domaine par domaine ; laissez-la désactivée sur le domaine qui ouvre le panneau, utilisé par le bouton phpMyAdmin. 8G refuse déjà /dbadmin/ et /mysqladmin/ : choisissez un autre alias. Depuis HestiaCP 1.10.11 avec nginx en proxy, phpMyAdmin est servi par nginx et n’atteint plus Apache : le refus est alors aussi écrit côté nginx (nginx.conf_smallguard8g, vérifié par nginx -t, retour arrière en cas d’échec) ; ces refus n’apparaissent pas dans l’onglet Activité.'],
        ['Cache navigateur', 'Avec Nginx, HestiaCP sert déjà les fichiers statiques avec une durée maximale : l’option « Cache navigateur » ne concerne que ce qui passe par Apache (extension absente de la liste Nginx du domaine, fichier produit par un script, serveur sans Nginx). Les ressources tierces (Google Fonts, Analytics…) ne sont pas concernées.'],
        ['Bannissements', 'Historique limité au journal Fail2ban et à sa dernière rotation (environ 7 jours). Paquets rejetés comptés depuis le dernier rechargement du pare-feu. « Débannir » ne retire pas une IP d’une liste ipset : la liste est reconstruite depuis sa source. Détections et « Proches du ban » : seuils (maxretry, findtime) et exemptions (ignoreip) lus dans la configuration (fail2ban-client -d, cache 1 h) ; un réglage changé à chaud sans rechargement n’y figure pas, ignoreself et ignorecommand ne sont reconnus que par les lignes « Ignore » du journal.'],
        ['Auto-Ban', 'IPv4 uniquement. Derrière Cloudflare sans IP réelle restaurée, un ban réseau est inefficace.'],
        ['Mises à jour', 'SmallGuard complète les mises à jour de WordPress, PrestaShop, PHP et des extensions ; il ne les remplace pas. Exemples de 2026 que seule la mise à jour corrige : php2shell (PHP 8.2.35, 8.3.36, 8.4.27 ou 8.5.12 au minimum), WP Rocket avant 3.24.2, et toute attaque envoyée dans le corps d’une requête POST.'],
        ['Mémoire', 'Environ 0,4 Mo par vhost protégé, partagé entre les processus Apache. HestiaCP crée deux vhosts par domaine (HTTP et HTTPS).'],
        ['Mesures', 'Tests et mesures réalisés sur un banc local, pas sur votre serveur : vérifier chaque site (paiement, formulaires, API) après activation.'],
    ],
];

// Vérifications de la version publiée : méthode et résultat mesuré.
$sgChecks = [
    ['Tests automatisés', '385 tests unitaires et d’intégration, Python 3.9 à 3.13, PHP 8.3, Apache 2.4.58 et nginx réels', 'Tous réussis'],
    ['Corpus d’attaques', 'Passé en 0.4.40. 219 requêtes : SQL, XSS, fichiers système, commandes, SSTI, SSRF, CRLF, fichiers sensibles et clés, WordPress (racine et sous-dossier), PrestaShop, scanners, robots de reconnaissance, sondes d’autres plateformes, charges Wapiti, méthodes', '217/219 par défaut · 218/219 avec toutes les options'],
    ['Essais OWASP CRS', '938 essais officiels de CRS 4.32 (niveau 1) rejoués dans l’URL : fichiers, commandes, PHP, gabarits, XSS, SQL ; hors Java, Windows et envoi de fichiers', '522 refusés (371 avant la v0.4.48) ; CRS reste plus large. 101 809 phrases en neuf langues envoyées comme recherches : 145 refusées par les règles SmallGuard, des lignes de commande ou de code et des chemins système'],
    ['Failles de 2026', '87 requêtes : wp2shell, dossier de mise à jour WordPress, dépôts WP Rocket, LiteSpeed Cache, Slider Revolution, profileur Symfony et filtres à facettes PrestaShop, injections dans le chemin, gabarits et fichiers secrets d’après OWASP CRS 4.32 ; 110 requêtes légitimes voisines', 'Toutes refusées sur Apache réel ; aucune requête légitime voisine bloquée'],
    ['Trafic légitime', 'Passé en 0.4.40. 156 requêtes : recherches accentuées ou ponctuées (« ... », « ; », guillemets), retours de paiement, REST, oEmbed, Gutenberg, formulaires, User-Agents courants, chemins voisins d’autres sites', 'Aucun blocage par défaut ; 2 avec Apache Decode'],
    ['Recherches françaises', '40 recherches courantes avec apostrophes et guillemets (« offre d’alternance », « l’alternative », « fiche d’information description »), encodées par un navigateur ou un formulaire', '16 refusées par 8G-QS-040, active par défaut ; toutes servies si elle est désactivée sur le domaine'],
    ['Fuzzing de mutations', '82 charges SQL, XSS, fichiers, commandes, SSTI et SSRF × 12 mutations (casse, espaces, tabulations, commentaires, encodage complet, préfixe, double encodage, Unicode) ; 400 requêtes légitimes générées', 'Toutes les mutations décodées une fois bloquées ; double encodage et Unicode sans danger pour une application ordinaire'],
    ['Fuzzing de jetons', 'Jetons aléatoires bruts et encodés (base64, base64url, hexadécimal, JWT, HMAC) sur Apache réel, puis 900 000 jetons simulés sur toutes les signatures de paramètres', 'Aucun blocage sur Apache ; ≈ 1 sur 225 000 en simulation'],
    ['sqlmap 1.10', 'Application volontairement vulnérable, --level 3 --risk 2, paramètres GET et formulaire POST', 'GET : 0/2 injectable (2/2 sans protection), revérifié en 0.4.32 ; POST : injectable, corps non inspecté'],
    ['Nikto 2.6', '8 100 requêtes, même application', '11 constats (en-têtes, page de connexion) contre 18 sans protection'],
    ['Wapiti 3', 'Modules sql, timesql, xss, exec, file, crlf, redirect, shellshock', 'Restent : injection SQL en POST, injection HTML sans script ; 3 contournements de la 0.4.22 corrigés'],
    ['Comparatif ModSecurity', 'OWASP CRS 3.3.5 PL1 sur le même banc', 'CRS : 138/223 attaques, 7 faux positifs, +1,5 ms ; couvre en plus les corps POST'],
    ['Vitesse', 'ab en keep-alive, avec ou sans paramètres, réglages par défaut et complets', '+0,15 à 0,6 ms par requête dynamique'],
    ['Montée en charge', '200 vhosts protégés : configtest et mémoire Apache', 'configtest 0,5 à 0,75 s'],
    ['Auto-Ban', 'Filtres Fail2ban rejoués sur un vrai journal de blocages, sur des connexions réussies ou échouées et sur des 403 Apache (mode paranoïaque, User-Agent forgé compris)', 'Seules les signatures sûres et les échecs de connexion sont comptés'],
    ['Intégrité', 'SHA256SUMS, php -l, node --check, bash -n ; installation puis désinstallation depuis l’archive', 'Conformes'],
    ['Affichage', 'Thèmes clair et Dark, largeurs de 320 à 1 440 px', 'Sans défilement horizontal'],
];
?>
<section class="sgw-info sgw-stack" aria-labelledby="sgw-info-title">
  <h2 class="sgw-sr" id="sgw-info-title">Informations</h2>
  <?php require_once __DIR__ . '/kpis.php';
  sg8gKpis([
      ['tone' => 'ok', 'icon' => 'fa-circle-check', 'value' => (string) (int) $sgChecks[0][1], 'label' => 'tests automatisés réussis', 'note' => 'v' . $sgVersion],
      ['tone' => 'ok', 'icon' => 'fa-shield-halved', 'value' => '217 / 219', 'label' => 'attaques du corpus bloquées', 'note' => 'réglages par défaut, v0.4.40'],
      ['tone' => 'warn', 'icon' => 'fa-user-check', 'value' => '0 / 156', 'label' => 'requêtes légitimes refusées', 'note' => 'hors apostrophes (8G-QS-040)'],
      ['tone' => 'info', 'icon' => 'fa-gauge-high', 'value' => '≤ 0,6 ms', 'label' => 'ajoutées par requête', 'note' => 'mesuré sur un banc local'],
  ]); ?>

  <div class="sgw-alert is-warn" role="note"><i class="fas fa-code-branch" aria-hidden="true"></i>
    <div><strong>Dépôt officiel.</strong> Les évolutions et corrections de SmallGuard 8G sont publiées uniquement sur le
      <?php if ($sgRepositoryUrl !== ''): ?><a href="<?= sg8gEscape($sgRepositoryUrl) ?>" target="_blank" rel="noopener noreferrer">dépôt officiel Phenix Info</a><?php else: ?>dépôt officiel Phenix Info<?php endif; ?>.
      Une copie modifiée ou un fork n'est ni suivi ni corrigé. Les fichiers installés sont remplacés à chaque mise à jour et contrôlés par <code>SHA256SUMS</code> : signalez un faux positif ou un contournement sur le dépôt plutôt que de modifier une règle localement. Pour un besoin propre à un site, utilisez une exception.</div></div>

  <div class="sgw-split">
    <div class="sgw-grow-1 sgw-stack">
      <?php foreach ($sgLimits as $sgLimitTitle => $sgLimitItems): ?>
        <section class="sgw-card" aria-label="<?= sg8gEscape($sgLimitTitle) ?>">
          <div class="sgw-pad"><h2><?= sg8gEscape($sgLimitTitle) ?></h2></div>
          <dl class="sgw-info-list">
            <?php foreach ($sgLimitItems as [$sgLimitName, $sgLimitText]): ?>
              <div><dt><?= sg8gEscape($sgLimitName) ?></dt><dd><?= sg8gEscape($sgLimitText) ?></dd></div>
            <?php endforeach; ?>
          </dl>
        </section>
      <?php endforeach; ?>
    </div>

    <section class="sgw-card sgw-table-card sgw-grow-2" aria-labelledby="sgw-info-tests">
      <div class="sgw-pad"><h2 id="sgw-info-tests">Tests, fuzzing et mesures</h2>
        <p class="sgw-muted">Réglages par défaut sauf mention contraire. Les tests automatisés et les failles de 2026 sont rejoués sur la v<?= sg8gEscape($sgVersion) ?> ; les mesures plus longues datent de la version indiquée ou d’une version antérieure.</p></div>
      <div class="sgw-table-box">
        <table class="sgw-table sgw-info-table">
          <thead><tr><th scope="col">Vérification</th><th scope="col">Méthode</th><th scope="col">Résultat</th></tr></thead>
          <tbody>
            <?php foreach ($sgChecks as [$sgCheckName, $sgCheckHow, $sgCheckResult]): ?>
              <tr><th scope="row"><?= sg8gEscape($sgCheckName) ?></th><td><?= sg8gEscape($sgCheckHow) ?></td><td><?= sg8gEscape($sgCheckResult) ?></td></tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <div class="sgw-table-foot"><span class="sgw-muted">Attaques non bloquées par choix : <code>server-status</code> (contrôle d'accès de mod_status) et accès direct à <code>wp-includes</code> (option désactivée par défaut, Multisite).</span></div>
    </section>
  </div>
</section>
