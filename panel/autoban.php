<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/** Guide d'installation manuelle Fail2ban ; aucun changement système n'est exécuté par cette page. */
if (!isset($sgAdmin) || $sgAdmin !== true) {
    http_response_code(403);
    exit;
}
$sgAbSteps = [
    [
        'id' => 'filtre',
        'label' => '1. Filtre des blocages SmallGuard',
        'detail' => 'Reconnaît uniquement les signatures d’attaque sans ambiguïté dans le journal dédié ; ni les 403 ordinaires, ni les signatures 8G. Accepte le journal avant et après la V0.4.27 (texte détecté et User-Agent en fin de ligne).',
        'script' => <<<'BASH'
sudo tee /etc/fail2ban/filter.d/smallguard8g.conf >/dev/null <<'EOF'
[Definition]
# Date ISO8601 du journal SmallGuard (fuseau inclus).
datepattern = ISO8601

# La date peut être retirée par Fail2ban avant la comparaison.
# Signatures qu'un visiteur légitime ne déclenche pas cinq fois en deux minutes,
# en IPv4 (pare-feu HestiaCP) : fichiers sensibles, code et wrappers PHP,
# commandes, injections nettes, scanners, sondes d'autres plateformes. Exclues : 8G, XSS, encodage.
# Depuis V0.4.27, la ligne se termine par le texte détecté et le User-Agent : « 403(?:\|.*)? ».
failregex = ^SG8G\|[^|]*\|[^|]+\|<IP4>\|(?:SG-LEAK|SG-FILE-BACKUP|SG-DB-DUMP|SG-WP-UPLOAD|SG-PS-UPLOAD|SG-WP-INSTALL|SG-WRAPPER|SG-PHP|SG-RCE|SG-SQLI|SG-LFI|SG-SSTI|SG-SSRF|SG-CRLF|SG-SCANNER|SG-PLATFORM|SG-PATH|SG-HEADERS|SG-WEBSHELL|SG-TRAP)\|-\|-\|(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\|[^|]*\|403(?:\|.*)?$

ignoreregex =
EOF
# Jail déjà active (mise à jour du filtre) : relire le nouveau filtre.
# sudo fail2ban-client reload smallguard8g
BASH,
    ],
    [
        'id' => 'action',
        'label' => '2. Action via le pare-feu natif HestiaCP',
        'detail' => 'Chaîne SG8G indépendante, limitée à HTTP/HTTPS (ports 80 et 443).',
        'script' => <<<'BASH'
sudo tee /etc/fail2ban/action.d/smallguard8g.conf >/dev/null <<'EOF'
[INCLUDES]
before = hestia.conf

[Definition]
# Actions HestiaCP avec verrou partagé pour éviter les conflits.
actionstart = /usr/bin/flock -w 30 /run/hestia-firewall.lock /usr/local/hestia/bin/v-add-firewall-chain <name> 80,443 TCP
actionstop = /usr/bin/flock -w 30 /run/hestia-firewall.lock /usr/local/hestia/bin/v-delete-firewall-chain <name>
actioncheck = /usr/sbin/iptables -C INPUT -p tcp -m multiport --dports 80,443 -j fail2ban-<name>
actionban = /usr/bin/flock -w 30 /run/hestia-firewall.lock /usr/local/hestia/bin/v-add-firewall-ban <ip> <name>
actionunban = /usr/bin/flock -w 30 /run/hestia-firewall.lock /usr/bin/env HESTIA_F2B_CALLER=1 /usr/local/hestia/bin/v-delete-firewall-ban <ip> <name>
actionflush =
EOF
BASH,
    ],
    [
        'id' => 'jail',
        'label' => '3. Jail désactivée par défaut',
        'detail' => 'Cinq blocages de haute confiance sur 120 secondes provoqueraient un ban de 15 minutes après activation.',
        'script' => <<<'BASH'
sudo tee /etc/fail2ban/jail.d/smallguard8g.local >/dev/null <<'EOF'
[smallguard8g]
enabled = false
filter = smallguard8g
logpath = /var/log/smallguard8g/blocked.log
backend = auto
usedns = no
maxretry = 5
findtime = 120
bantime = 900
# Ajouter votre IP publique d'administration avant activation.
ignoreip = 127.0.0.1/8 ::1
action = smallguard8g[name=SG8G]
EOF
BASH,
    ],
    [
        'id' => 'connexion',
        'label' => '4. Force brute sur les connexions (facultatif)',
        'detail' => 'SmallGuard ne voit pas les essais de mots de passe : cette jail compte les POST de connexion WordPress et du back-office PrestaShop dans les journaux Apache des domaines (IP réelle via mod_remoteip). Six essais en cinq minutes : ban de 30 minutes.',
        'script' => <<<'BASH'
sudo tee /etc/fail2ban/filter.d/smallguard8g-login.conf >/dev/null <<'EOF'
[Definition]
# Journaux Apache des domaines HestiaCP (format combined, IP réelle via mod_remoteip).
datepattern = ^[^\[]*\[({DATE})

# WordPress : un échec de connexion répond 200 (une réussite redirige en 302).
# PrestaShop : connexion AJAX du back-office (dossier admin renommé, contenant « admin »).
failregex = ^<IP4> \S+ \S+ \[[^\]]*\] "POST /wp-login\.php(?:\?[^ "]*)? HTTP/[0-9.]+" 200
            ^<IP4> \S+ \S+ \[[^\]]*\] "POST /[^/ "]*admin[^/ "]*/index\.php(?:\?(?:rand=[0-9]+|controller=AdminLogin[^ "]*))? HTTP/[0-9.]+" 200

ignoreregex =
EOF

sudo tee /etc/fail2ban/jail.d/smallguard8g-login.local >/dev/null <<'EOF'
[smallguard8g-login]
enabled = false
filter = smallguard8g-login
# Domaines créés après l'activation : recharger Fail2ban pour les surveiller.
logpath = /var/log/apache2/domains/*.log
backend = auto
usedns = no
maxretry = 6
findtime = 300
bantime = 1800
# Ajouter votre IP publique d'administration avant activation.
ignoreip = 127.0.0.1/8 ::1
action = smallguard8g[name=SG8GLOGIN]
EOF
BASH,
    ],
    [
        'id' => 'paranoiaque',
        'label' => '5. Auto-Ban paranoïaque (facultatif)',
        'detail' => 'Compte tous les 403 des journaux Apache des domaines : blocages SmallGuard (8G compris), .htaccess, applications. Cinq 403 en dix minutes : ban d’une heure. Plus large que la jail des signatures sûres, donc plus exposé aux faux positifs : les 403 ordinaires de WordPress (jeton admin-ajax expiré, API REST hors connexion) sont ignorés.',
        'script' => <<<'BASH'
sudo tee /etc/fail2ban/filter.d/smallguard8g-paranoid.conf >/dev/null <<'EOF'
[Definition]
# Journaux Apache des domaines HestiaCP (format combined, IP réelle via mod_remoteip).
datepattern = ^[^\[]*\[({DATE})

# Rafales de 403 Apache (HestiaCP multi-site, SmallGuard 8G compris). Le code 503 n'est pas
# compté : il vient d'une surcharge ou d'une maintenance et bannirait de vrais visiteurs.
failregex = ^<IP4> \S+ \S+ .*?"[A-Z]+ [^"]* HTTP/[0-9.]+" 403

# 403 normaux de WordPress pour un visiteur légitime :
# jeton admin-ajax expiré, API REST hors connexion (wc-admin…), sauf la liste des comptes.
# Sûr malgré « .*? » : Apache échappe les guillemets du Referer et du User-Agent (\"), et
# « HTTP/[0-9.]+" » n'accepte pas la barre oblique inverse ; seule la vraie requête correspond.
# _wpsafe : l'exception ne vaut que pour une requête propre. Apache normalise le chemin
# (/wp-json/../.env = /.env) mais le journal garde la requête brute : « .. », « %2e »,
# guillemets, < > ( ) ; | ` $ et mots d'injection font compter le 403. %% = % (Fail2ban).
_wpsafe = (?![^"]*(?:\.\.|%%2[eE]|%%2[27]|%%2[89]|%%3[bBcCeE]|%%60|%%7[bBcCdD]|%%00|(?i:union|select|sleep|benchmark|concat|php:|/etc/|base64)))[\w.~/?&=%%,:+@\[\]-]*
# Liste des comptes toujours comptée, quelle que soit la casse (WordPress l'accepte) ou un / en trop.
_users = (?!/*(?i:wp/v2/users))
ignoreregex = ^<IP4> \S+ \S+ .*?"[A-Z]+ /wp-admin/admin-ajax\.php%(_wpsafe)s HTTP/[0-9.]+" 403
              ^<IP4> \S+ \S+ .*?"[A-Z]+ /wp-json/%(_users)s%(_wpsafe)s HTTP/[0-9.]+" 403
              ^<IP4> \S+ \S+ .*?"[A-Z]+ /\?rest_route=/%(_users)s%(_wpsafe)s HTTP/[0-9.]+" 403
EOF

sudo tee /etc/fail2ban/jail.d/smallguard8g-paranoid.local >/dev/null <<'EOF'
[smallguard8g-paranoid]
enabled = false
filter = smallguard8g-paranoid
# Domaines créés après l'activation : recharger Fail2ban pour les surveiller.
# Les *.error.log sont lus aussi, sans effet : leurs lignes ne correspondent pas au filtre.
logpath = /var/log/apache2/domains/*.log
backend = auto
usedns = no
maxretry = 5
findtime = 600
bantime = 3600
# Ajouter votre IP publique d'administration avant activation.
ignoreip = 127.0.0.1/8 ::1
action = smallguard8g[name=SG8GPARA]
EOF
BASH,
    ],
    [
        'id' => 'piege',
        'label' => '6. Piège : ban au premier passage (facultatif)',
        'detail' => 'Deux pièges qu’aucun visiteur ne rencontre : une porte dérobée PHP connue (alfa.php, wso.php…) et le dossier /admin-backup/. Une seule requête suffit : ban de 24 heures. Les requêtes provoquées par la page d’un autre site ne comptent pas. Pour le dossier, cocher « Dossier piège » sur le domaine et ajouter la ligne Disallow à son robots.txt : sans elle, un moteur de recherche pourrait y entrer.',
        'script' => <<<'BASH'
# robots.txt de chaque domaine où « Dossier piège » est coché (sous « User-agent: * ») :
#   Disallow: /admin-backup/

sudo tee /etc/fail2ban/filter.d/smallguard8g-trap.conf >/dev/null <<'EOF'
[Definition]
datepattern = ISO8601
failregex = ^SG8G\|[^|]*\|[^|]+\|<IP4>\|(?:SG-TRAP|SG-WEBSHELL)\|-\|-\|[A-Z]+\|[^|]*\|403(?:\|.*)?$
ignoreregex =
EOF

sudo tee /etc/fail2ban/jail.d/smallguard8g-trap.local >/dev/null <<'EOF'
[smallguard8g-trap]
enabled = false
filter = smallguard8g-trap
logpath = /var/log/smallguard8g/blocked.log
backend = auto
usedns = no
maxretry = 1
findtime = 600
bantime = 86400
# Ajouter votre IP publique d'administration avant activation.
ignoreip = 127.0.0.1/8 ::1
action = smallguard8g[name=SG8GTRAP]
EOF
BASH,
    ],
    [
        'id' => 'verification',
        'label' => '7. Vérifier avant toute activation',
        'detail' => 'Examiner les correspondances et la prise en charge des dates et des IP avant de modifier le service.',
        'script' => <<<'BASH'
sudo fail2ban-regex /var/log/smallguard8g/blocked.log /etc/fail2ban/filter.d/smallguard8g.conf
# Force brute : remplacer exemple.fr par un domaine WordPress ou PrestaShop du serveur.
sudo fail2ban-regex /var/log/apache2/domains/exemple.fr.log /etc/fail2ban/filter.d/smallguard8g-login.conf
# Paranoïaque : les 403 retenus d'un domaine, avec les lignes correspondantes.
sudo fail2ban-regex /var/log/apache2/domains/exemple.fr.log /etc/fail2ban/filter.d/smallguard8g-paranoid.conf --print-all-matched
# Piège : liste les requêtes qui auraient provoqué un ban.
sudo fail2ban-regex /var/log/smallguard8g/blocked.log /etc/fail2ban/filter.d/smallguard8g-trap.conf --print-all-matched
sudo fail2ban-client -t
BASH,
    ],
    [
        'id' => 'activation',
        'label' => '8. Activation manuelle (après validation)',
        'detail' => 'Vérifier les IP de confiance dans ignoreip, puis activer explicitement chaque jail.',
        'script' => <<<'BASH'
sudo nano /etc/fail2ban/jail.d/smallguard8g.local
# Remplacer « enabled = false » par « enabled = true ».
# Ajouter impérativement l'IP publique d'administration à ignoreip.
# Force brute (facultatif) : même opération dans smallguard8g-login.local.
# Paranoïaque (facultatif) : même opération dans smallguard8g-paranoid.local.
# Piège (facultatif) : même opération dans smallguard8g-trap.local.
sudo fail2ban-client -t
sudo fail2ban-client reload
sudo fail2ban-client status smallguard8g
sudo fail2ban-client status smallguard8g-login
sudo fail2ban-client status smallguard8g-paranoid
BASH,
    ],
    [
        'id' => 'desactivation',
        'label' => '9. Désactiver ou débannir',
        'detail' => 'Le débannissement ne concerne que les jails SmallGuard ; désactiver une jail arrête ses nouveaux bans.',
        'script' => <<<'BASH'
# Débannir une IP précise (remplacer par l'IP concernée) :
sudo fail2ban-client set smallguard8g unbanip 203.0.113.10
sudo fail2ban-client set smallguard8g-login unbanip 203.0.113.10
sudo fail2ban-client set smallguard8g-paranoid unbanip 203.0.113.10
sudo fail2ban-client set smallguard8g-trap unbanip 203.0.113.10

# Désactiver totalement :
sudo nano /etc/fail2ban/jail.d/smallguard8g.local
sudo nano /etc/fail2ban/jail.d/smallguard8g-login.local
sudo nano /etc/fail2ban/jail.d/smallguard8g-paranoid.local
sudo nano /etc/fail2ban/jail.d/smallguard8g-trap.local
# Remplacer « enabled = true » par « enabled = false ».
sudo fail2ban-client reload
BASH,
    ],
];
// Présentation du guide : libellé court, nature de l'étape et fichier concerné.
$sgAbMeta = [
    'filtre' => ['Filtre', 'Création de fichier', 'filter.d/smallguard8g.conf'],
    'action' => ['Action', 'Création de fichier', 'action.d/smallguard8g.conf'],
    'jail' => ['Jail', 'Création de fichier', 'jail.d/smallguard8g.local'],
    'connexion' => ['Force brute', 'Facultatif · deux fichiers', 'jail.d/smallguard8g-login.local'],
    'paranoiaque' => ['Paranoïaque', 'Facultatif · tous les 403', 'jail.d/smallguard8g-paranoid.local'],
    'piege' => ['Piège', 'Facultatif · ban immédiat', 'jail.d/smallguard8g-trap.local'],
    'verification' => ['Vérification', 'Lecture seule', ''],
    'activation' => ['Activation', 'Modification du service', 'jail.d/smallguard8g.local'],
    'desactivation' => ['Désactiver ou débannir', 'Retour arrière', ''],
];
$sgAbChecks = [
    ['Fail2ban installé et actif', 'systemctl status fail2ban'],
    ['Pare-feu HestiaCP activé', 'Serveur › Pare-feu'],
    ['IP réelle du visiteur vérifiée', 'mod_remoteip : journal SmallGuard et journaux Apache des domaines'],
    ['IP d’administration ajoutée à ignoreip', 'Sinon vous risquez de vous bannir vous-même'],
    ['Pas de proxy Cloudflare non traité', 'Ou IP réelle restaurée par Apache'],
];
// Filtre installé avant la V0.4.27 : il s'arrête à « |403 » et ne lit plus les lignes enrichies.
$sgAbFilterOutdated = (($sgEngine['fail2ban_filter'] ?? '') === 'outdated');
?>
<section class="sgw-autoban" aria-labelledby="sgw-ab-title">
  <?php if ($sgAbFilterOutdated): ?>
  <div class="sgw-alert is-bad" role="alert"><i class="fas fa-circle-exclamation" aria-hidden="true"></i>
    <div><strong>Filtre Fail2ban à mettre à jour.</strong> Depuis la V0.4.27, le journal SmallGuard ajoute le texte détecté et le User-Agent en fin de ligne. Le filtre installé (<code>filter.d/smallguard8g.conf</code>) se termine par <code>\|403$</code> : il ne reconnaît plus les nouveaux blocages et la jail <code>smallguard8g</code> ne bannit plus. Recopiez l’étape 1, puis <code>sudo fail2ban-client reload smallguard8g</code>. Les jails force brute et paranoïaque ne sont pas concernées.</div></div>
  <?php endif; ?>
  <?php require_once __DIR__ . '/kpis.php';
  sg8gKpis([
      ['tone' => 'info', 'icon' => 'fa-file-lines', 'value' => 'blocked.log', 'label' => '1 · Journal lu', 'note' => 'blocages du pare-feu seuls'],
      ['tone' => 'info', 'icon' => 'fa-filter', 'value' => 'Attaques sûres', 'label' => '2 · Signatures comptées', 'note' => 'fichiers, injections, scanners'],
      ['tone' => 'warn', 'icon' => 'fa-gauge-high', 'value' => '5 en 120 s', 'label' => '3 · Seuil', 'note' => 'par IPv4, tous domaines'],
      ['tone' => 'bad', 'icon' => 'fa-ban', 'value' => '15 minutes', 'long' => true, 'label' => '4 · Ban', 'note' => 'ports 80 et 443, chaîne SG8G'],
  ]); ?>
  <div class="sgw-card sgw-pad"><h2 id="sgw-ab-title">Auto-Ban avec Fail2ban</h2>
    <p class="sgw-muted">Guide d'installation manuelle sur HestiaCP, jails désactivées par défaut. Aucune modification du serveur n'est effectuée par cet onglet.</p></div>

  <div class="sgw-split">
    <aside class="sgw-grow-1 sgw-stack">
      <nav class="sgw-card sgw-steps" aria-label="Étapes du guide" data-sgw-js-only hidden>
        <ol>
          <?php $n = 0; foreach ($sgAbSteps as $step): $n++; $m = $sgAbMeta[$step['id']] ?? [$step['label'], '', '']; ?>
            <li><button type="button" data-sgw-step="<?= sg8gEscape($step['id']) ?>"><span class="sgw-step-num"><?= $n ?></span><span><strong><?= sg8gEscape($m[0]) ?></strong><small><?= sg8gEscape($m[1]) ?></small></span></button></li>
          <?php endforeach; ?>
        </ol>
      </nav>
      <section class="sgw-card sgw-pad" aria-labelledby="sgw-ab-prereq">
        <div class="sgw-row-between"><h3 id="sgw-ab-prereq">Avant d'activer</h3><small class="sgw-muted" data-sgw-check-count></small></div>
        <span class="sgw-meter" aria-hidden="true"><span data-sgw-check-bar style="width:0%"></span></span>
        <ul class="sgw-checklist">
          <?php foreach ($sgAbChecks as $i => [$label, $hint]): ?>
            <li><label><input type="checkbox" data-sgw-check="<?= (int) $i ?>"><span><strong><?= sg8gEscape($label) ?></strong><small><?= sg8gEscape($hint) ?></small></span></label></li>
          <?php endforeach; ?>
        </ul>
        <p class="sgw-muted">Cases mémorisées dans ce navigateur uniquement.</p>
      </section>
    </aside>

    <div class="sgw-grow-2 sgw-stack">
      <?php $n = 0; foreach ($sgAbSteps as $step): $n++; $m = $sgAbMeta[$step['id']] ?? ['', '', '']; ?>
        <section class="sgw-card sgw-step-panel" data-sgw-step-panel="<?= sg8gEscape($step['id']) ?>" aria-labelledby="sgw-ab-h-<?= sg8gEscape($step['id']) ?>">
          <div class="sgw-pad sgw-row-between sgw-wrap">
            <div><small class="sgw-overline">Étape <?= $n ?> sur <?= count($sgAbSteps) ?><?= $m[1] !== '' ? ' · ' . sg8gEscape($m[1]) : '' ?></small>
              <h3 id="sgw-ab-h-<?= sg8gEscape($step['id']) ?>"><?= sg8gEscape($step['label']) ?></h3>
              <p class="sgw-muted"><?= sg8gEscape($step['detail']) ?></p></div>
            <?php if ($m[2] !== ''): ?><code class="sgw-file"><?= sg8gEscape($m[2]) ?></code><?php endif; ?>
          </div>
          <div class="sgw-terminal">
            <div class="sgw-terminal-bar"><span>Terminal SSH · administrateur</span>
              <button type="button" class="sgw-copy" data-sgw-ab-copy="<?= sg8gEscape($step['id']) ?>" aria-label="Copier : <?= sg8gEscape($step['label']) ?>"><i class="fas fa-copy" aria-hidden="true"></i> Copier</button></div>
            <pre class="sgw-ab-code"><code id="sgw-ab-<?= sg8gEscape($step['id']) ?>"><?= sg8gEscape($step['script']) ?></code></pre>
          </div>
          <div class="sgw-pad sgw-row-between" data-sgw-js-only hidden>
            <button type="button" class="sgw-btn is-ghost" data-sgw-step-prev>Étape précédente</button>
            <button type="button" class="sgw-btn is-primary" data-sgw-step-next>Étape suivante</button>
          </div>
        </section>
      <?php endforeach; ?>
      <div class="sgw-alert is-warn" role="note"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>
        <div><strong>Limites connues.</strong> IPv4 uniquement. Derrière Cloudflare sans IP réelle restaurée, un ban réseau est inefficace. Les commandes sont à coller manuellement dans un terminal SSH ; elles créent ou remplacent les fichiers <code>smallguard8g</code> (<code>smallguard8g-login</code> pour la force brute, <code>smallguard8g-paranoid</code> pour le mode paranoïaque) dans la configuration Fail2ban. Valider avec <code>fail2ban-regex</code> avant activation. Les jails sont indépendantes : chacune compte ses propres événements. Le mode paranoïaque peut compléter la jail des signatures sûres, qui bannit plus vite sur les attaques nettes.</div></div>
    </div>
  </div>
</section>
