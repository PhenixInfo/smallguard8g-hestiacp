<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/** SmallGuard 8G : vue du panneau HestiaCP (thèmes clair et Dark). Aucune action système ici. */
if (!isset($sgEngine, $sgAdmin, $sgDefaults)) {
    http_response_code(403);
    exit;
}

/** Affiche une date du journal au format français ; le moteur l'a déjà ramenée à l'heure du serveur. */
function sg8gDateFr(mixed $value): string
{
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4}$/D', $value)) {
        return is_string($value) ? $value : '';
    }
    $date = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:sO', $value);
    $errors = DateTimeImmutable::getLastErrors();
    return $date instanceof DateTimeImmutable && ($errors === false || ($errors['warning_count'] === 0 && $errors['error_count'] === 0))
        ? $date->format('d/m/Y H:i:s') : $value;
}
/** Retourne la fiche AbuseIPDB uniquement pour une véritable IP publique. */
function sg8gAbuseUrl(mixed $ip): string
{
    // GLOBAL_RANGE exclut aussi les réseaux de documentation et d'autres plages non routables.
    $flags = defined('FILTER_FLAG_GLOBAL_RANGE') ? FILTER_FLAG_GLOBAL_RANGE
        : (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP, $flags) === false) {
        return '';
    }
    return 'https://www.abuseipdb.com/check/' . rawurlencode($ip);
}
$selectedKey = ($sgSelected['user'] ?? '') . '/' . ($sgSelected['domain'] ?? '');
$sgVersion = $sgVersion ?? '';
$sgStats = isset($sgStats) && is_array($sgStats) ? $sgStats : [];
$sgDark = !empty($sgDark);
$active = !empty($sgSelected['active']);
$selectedOptions = $active ? ($sgSelected['options'] ?? []) : $sgDefaults;
// Domaine à réenregistrer : les protections devenues actives par défaut depuis la version
// de son fichier sont pré-cochées (Enregistrer suffit, chaque case reste décochable).
$sgNewDefaults = ['0.4.16' => ['sg_core'], '0.4.17' => ['hide_powered_by'], '0.4.18' => ['sg_injections'], '0.4.21' => ['cms']];
$sgAddedDefaults = [];
$sgFrom = '0';
if ($active && !empty($sgSelected['needs_reapply'])) {
    $sgFrom = (string) ($sgSelected['generator_version'] ?? '') ?: '0';
    foreach ($sgNewDefaults as $since => $keys) {
        if (version_compare($sgFrom, $since, '<')) {
            foreach ($keys as $key) {
                if (in_array($key, $sgDefaults, true) && !in_array($key, $selectedOptions, true)) { $sgAddedDefaults[] = $key; }
            }
        }
    }
    $selectedOptions = array_merge($selectedOptions, $sgAddedDefaults);
}
$excluded = $active ? ($sgSelected['skip'] ?? []) : [];
$disabledRules = $active ? ($sgSelected['skip_rules'] ?? []) : $sgRecommendedSkipped;
// Signatures 8G désactivées par défaut depuis une version (faux positifs avérés).
$sgNewSkips = ['0.4.20' => ['8G-QS-019'], '0.4.22' => ['8G-QS-039']];
$sgAddedSkips = [];
if ($active && !empty($sgSelected['needs_reapply'])) {
    foreach ($sgNewSkips as $since => $ids) {
        if (version_compare($sgFrom, $since, '<')) {
            foreach ($ids as $id) { if (!in_array($id, $disabledRules, true)) { $sgAddedSkips[] = $id; } }
        }
    }
    $disabledRules = array_merge($disabledRules, $sgAddedSkips);
}
$exceptionsList = $active ? ($sgSelected['exceptions'] ?? []) : [];
// Comptes réels issus du catalogue : 8G + règles SmallGuard, et règles actives pour ce domaine.
$sgCount8G = 0; $sgCountOwn = 0; $sgCountActive = 0;
foreach ($sgCatalogue as $item) {
    if (!is_array($item) || !is_string($item['id'] ?? null)) { continue; }
    if (($item['family'] ?? '8G') === '8G') {
        $sgCount8G++;
        $on = !in_array($item['group'] ?? '', $excluded, true) && !in_array($item['id'], $disabledRules, true);
    } else {
        $sgCountOwn++;
        $on = (bool) array_intersect(array_filter(explode(',', (string) ($item['option'] ?? ''))), $selectedOptions);
    }
    $sgCountActive += $on ? 1 : 0;
}
$exceptionLines = [];
foreach ($exceptionsList as $ex) {
    if (is_array($ex) && isset($ex['rule'], $ex['method'], $ex['path'])) {
        $exceptionLines[] = implode('|', [$ex['rule'], $ex['method'], $ex['path']]);
    }
}
// Depuis les logs, pré-remplissage seulement : l'administrateur doit enregistrer via CSRF.
$prefilled = false;
$fromLog = [$_GET['exc_rule'] ?? '', $_GET['exc_method'] ?? '', $_GET['exc_path'] ?? ''];
if (count(array_filter($fromLog, 'is_string')) === 3
    && in_array($fromLog[1], ['*','GET','POST','HEAD','OPTIONS','PUT','PATCH','DELETE'], true)
    && preg_match('/^\/[A-Za-z0-9_\/.~+\-]{1,179}$/D', $fromLog[2])) {
    foreach ($sgCatalogue as $item) {
        if (($item['id'] ?? null) === $fromLog[0]) {
            $newLine = implode('|', $fromLog);
            if (!in_array($newLine, $exceptionLines, true)) { $exceptionLines[] = $newLine; $prefilled = true; }
            break;
        }
    }
}
$ruleNames = [];
foreach ($sgCatalogue as $item) {
    if (is_array($item) && is_string($item['id'] ?? null)) { $ruleNames[$item['id']] = (string) ($item['name'] ?? ''); }
}

$base = '/plugins/smallguard8g/';
$siteParams = ['user' => $sgSelected['user'] ?? '', 'domain' => $sgSelected['domain'] ?? ''];
$protectionUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'protection']);
$activityUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'activity']);
// Activité : portée courante conservée par les liens et le formulaire de filtre.
$sgScope = isset($sgScope) && $sgScope === 'all' ? 'all' : 'site';
$sgSiteScope = $sgScope === 'site' && !empty($sgSelected);
$activityAllUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'activity', 'scope'=>'all']);
$scopeParams = $sgSiteScope ? [] : ['scope' => 'all'];
$advancedUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'advanced']);
$bansUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'bans']);
$autoBanUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'autoban']);
$infoUrl = $base . '?' . http_build_query($siteParams + ['tab'=>'info']);
$domainsOk = array_values(array_filter($sgAll, 'is_array'));
$protectedCount = count(array_filter($domainsOk, static fn(array $domain): bool => !empty($domain['active'])));
$sgPending = array_values(array_filter($domainsOk, static fn(array $domain): bool => !empty($domain['needs_reapply'])));
$filteredDomains = array_unique(array_column($domainsOk, 'domain'));

// Recherche d'une IP, commune à Activité et Bannissements : ouvre sa fiche.
$sgAskedIp = $sgTab === 'bans' ? (string) ($sgBanIp ?? '') : '';
$sgIpSearch = static function () use ($base, $siteParams, $sgAskedIp): void { ?>
    <form method="get" action="<?= sg8gEscape($base) ?>#sgw-ip" class="sgw-ipsearch" role="search" aria-label="Rechercher une IP">
      <input type="hidden" name="tab" value="bans"><input type="hidden" name="user" value="<?= sg8gEscape($siteParams['user'] ?? '') ?>"><input type="hidden" name="domain" value="<?= sg8gEscape($siteParams['domain'] ?? '') ?>">
      <label class="sgw-search"><i class="fas fa-magnifying-glass" aria-hidden="true"></i><span class="sgw-sr">Adresse IP</span>
        <input type="search" name="ip" class="form-control" maxlength="45" required placeholder="Rechercher une IP…" value="<?= sg8gEscape($sgAskedIp) ?>"></label>
      <button class="sgw-btn is-primary" type="submit">Voir la fiche</button>
    </form>
<?php };
require_once __DIR__ . '/kpis.php';
$sgFmt = static fn(int $n): string => number_format($n, 0, ',', "\u{202F}");
// Synthèse 24 h (commande stats) : valeurs entières uniquement.
$statTotal = (int) ($sgStats['total'] ?? 0);
$statPlus = !empty($sgStats['capped']) ? '+' : ''; // lecture bornée : total minimal
$statIps = (int) ($sgStats['unique_ips'] ?? 0);
$statDomains = is_array($sgStats['domains'] ?? null) ? $sgStats['domains'] : [];
$statHourly = array_map('intval', is_array($sgStats['hourly'] ?? null) ? array_slice($sgStats['hourly'], 0, 168) : []);
$statTop = is_array($sgStats['top'] ?? null) ? array_slice($sgStats['top'], 0, 5) : [];
$statMax = max(1, ...($statHourly ?: [0]));
$topMax = max(1, (int) ($statTop[0]['count'] ?? 1));
// IP les plus bloquées (même portée que la synthèse).
$statTopIps = array_values(array_filter(is_array($sgStats['top_ips'] ?? null) ? array_slice($sgStats['top_ips'], 0, 5) : [],
    static fn($t) => is_array($t) && is_string($t['ip'] ?? null) && filter_var($t['ip'], FILTER_VALIDATE_IP) !== false));
$statIpMax = max(1, (int) ($statTopIps[0]['count'] ?? 1));

/** État affiché d'un domaine : ok, pending ou off. */
function sg8gState(array $d): string
{
    if (!empty($d['needs_reapply'])) { return 'pending'; }
    return !empty($d['active']) ? 'ok' : 'off';
}
$stateLabels = ['ok' => 'Protégé', 'pending' => 'À réenregistrer', 'off' => 'Inactif'];
$stateCounts = ['ok' => 0, 'pending' => 0, 'off' => 0];
foreach ($domainsOk as $d) { $stateCounts[sg8gState($d)]++; }

// Présentation des options : cartes à plusieurs options en pleine largeur sur deux colonnes ; Fichiers et Robots IA par paire.
$sgGroupMeta = [
    'cms' => ['WordPress et PrestaShop', 'Chemins propres à ces CMS : sans effet sur un autre site ; wp-admin reste accessible.'],
    'smallguard' => ['Firewall Rules by SmallGuard', 'Règles Phenix Info, sur les paramètres décodés comme les lit PHP.'],
    'files' => ['Fichiers et secrets', 'Configurations, sauvegardes, dumps et gabarits.'],
    'bots' => ['Robots IA', 'Ultimate AI Block List v1.8 (Perishable Press), adaptée ; robots.txt reste lisible.'],
    'headers' => ['En-têtes HTTP', 'Posés seulement si l’application ne les envoie pas, jamais en double.'],
    'server' => ['Serveur', 'Méthodes, listing et Host ; outils d’administration HestiaCP servis sur chaque domaine.'],
    'performance' => ['Performance', 'Avec Nginx, HestiaCP met déjà en cache les fichiers qu’il sert ; cette option couvre ce qui passe par Apache.'],
];
$sgOptionMeta = [
    'data_leak' => ['files', 'Fichiers sensibles exposés', 'Tout fichier caché (.env, .git, .aws…) sauf .well-known, composer.json, dumps, gabarits .tpl/.twig', 'Recommandé'],
    'nosniff' => ['headers', 'X-Content-Type-Options', 'nosniff', ''],
    'referrer_policy' => ['headers', 'Referrer-Policy', 'strict-origin-when-cross-origin', ''],
    'xframe' => ['headers', 'X-Frame-Options', 'SAMEORIGIN, facultatif', ''],
    'hide_powered_by' => ['headers', 'Masquer X-Powered-By', 'Version PHP retirée des réponses', 'Recommandé'],
    'permissions_policy' => ['headers', 'Permissions-Policy', 'Caméra, micro, USB coupés ; géolocalisation au site seul ; paiement jamais bloqué', ''],
    'ai_bots' => ['bots', 'Entraînement et collecte', 'GPTBot, ClaudeBot, CCBot, Bytespider… ; recherche IA permise', ''],
    'ai_search' => ['bots', 'Recherche et assistants', 'ChatGPT, Claude, Perplexity, Le Chat… ; le site sort des réponses IA', ''],
    'cms' => ['cms', 'Protections WordPress et PrestaShop', 'XML-RPC (Jetpack), ?author=ID, liste des comptes REST hors connexion, PHP dans les uploads, installateur, readme.html, sauvegardes, app/config, var ; aussi en sous-dossier', 'Recommandé'],
    'wp_internal_php' => ['cms', 'WordPress : includes internes', 'Accès direct à wp-includes', 'Multisite : vérifier'],
    'sg_core' => ['smallguard', 'Scanners, sondes et wrappers PHP', 'Nuclei, zgrab, Censys… ; portes dérobées connues ; sondes Java, routeurs, VPN ; php://, phar://', 'Recommandé'],
    'sg_injections' => ['smallguard', 'Injections renforcées', 'SQL, XSS, commandes, PHP, fichiers système, SSTI, SSRF, CRLF ; aussi dans le chemin, le Referer, le User-Agent et les cookies', 'Recommandé'],
    'apache_decode' => ['smallguard', 'Apache Decode', 'Signatures 8G rejouées sur les paramètres décodés (%xx)', ''],
    'honeypot' => ['smallguard', 'Dossier piège', '/admin-backup/ : à interdire dans robots.txt ; seul un robot indélicat y va. Ban au premier passage avec la jail « Piège » (onglet Auto-Ban)', 'Ne pas créer ce dossier'],
    'empty_ua' => ['smallguard', 'User-Agent absent', 'Requêtes sans User-Agent ; certains webhooks et sondes de supervision n’en envoient pas', 'Vérifier les intégrations'],
    'indexes' => ['server', 'Listing des répertoires', 'Options -Indexes', ''],
    'trace' => ['server', 'Méthodes TRACE et TRACK', 'Aussi couvert par 8G-METHOD-001', ''],
    'host_strict' => ['server', 'Host strict', 'Domaine et alias HestiaCP', ''],
    'static_cache' => ['performance', 'Cache navigateur des fichiers statiques', 'Images, polices, CSS, JS, médias : 1 an. Jamais PHP, HTML, JSON ni 404 ; un Cache-Control du site est conservé', ''],
    'block_pma' => ['server', 'phpMyAdmin et phpPgAdmin', '/phpmyadmin et l’alias défini dans HestiaCP, ouverts par défaut sur tous les domaines', 'Hors domaine du panneau'],
];
$sgFamilies = [
    'SMALLGUARD' => 'Firewall Rules by SmallGuard',
    'AI' => 'Robots IA',
    'FILES' => 'Fichiers et secrets',
    'CMS' => 'WordPress et PrestaShop',
    'SERVER' => 'Serveur',
    'HEADERS' => 'En-têtes et directives',
];
// Le bouton phpMyAdmin de HestiaCP ouvre https://<hôte du panneau>/<alias>/ (list_db.php) :
// bloquer ce domaine casse le bouton et la connexion automatique (hestia-sso.php).
$sgPanelHosts = array_filter([
    strtolower((string) explode(':', (string) ($_SERVER['HTTP_HOST'] ?? ''))[0]),
    strtolower((string) gethostname()),
]);
$sgPmaWarn = false;
if ($sgSelected) {
    $sgSelDomain = strtolower((string) ($sgSelected['domain'] ?? ''));
    foreach ($sgPanelHosts as $h) {
        if ($sgSelDomain === $h || (strpos($h, '.') === false && strpos($sgSelDomain, $h . '.') === 0)) { $sgPmaWarn = true; }
    }
}
$sgGrouped = [];
foreach ($sgOptions as $key => $label) {
    $meta = $sgOptionMeta[$key] ?? ['files', $label, '', ''];
    $sgGrouped[$meta[0]][$key] = $meta;
}
$sgMethods = ['GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE', '*'];
$groupCounts = [];
foreach ($sgCatalogue as $item) {
    if (is_array($item) && isset($item['group'])) { $groupCounts[$item['group']] = ($groupCounts[$item['group']] ?? 0) + 1; }
}
$tabs = [
    'protection' => [$protectionUrl, 'fa-shield-halved', 'Protection'],
    'activity' => [$activityUrl, 'fa-chart-line', 'Activité'],
    'bans' => [$bansUrl, 'fa-user-lock', 'Bannissements'],
    'advanced' => [$advancedUrl, 'fa-list-check', 'Catalogue et diagnostic'],
    'autoban' => [$autoBanUrl, 'fa-ban', 'Auto-Ban'],
    'info' => [$infoUrl, 'fa-circle-info', 'Informations'],
];
?>
<link rel="stylesheet" href="/plugins/smallguard8g/style.css?v=<?= rawurlencode($sgVersion) ?>">
<div class="toolbar"><div class="toolbar-inner">
  <div class="toolbar-buttons"><a href="/list/web/" class="button button-secondary button-back"><i class="fas fa-arrow-left icon-blue" aria-hidden="true"></i>Domaines web</a></div>
  <div class="toolbar-buttons">
    <?php if ($sgTab === 'protection' && $sgSelected): ?>
      <span class="sgw-toolbar-note" data-sgw-dirty-mirror>Aucune modification</span>
      <button type="submit" class="button" form="sgw-form"><i class="fas fa-floppy-disk icon-purple" aria-hidden="true"></i>Enregistrer</button>
    <?php else: ?>
      <span class="sgw-toolbar-note"><i class="fas fa-shield-halved" aria-hidden="true"></i> SmallGuard 8G v<?= sg8gEscape($sgVersion) ?></span>
    <?php endif; ?>
  </div>
</div></div>
<main class="container sgw<?= $sgDark ? ' sgw-theme-dark' : '' ?>">
  <header class="sgw-head">
    <div>
      <h1>SmallGuard 8G <span class="sgw-version">v<?= sg8gEscape($sgVersion) ?></span></h1>
      <p class="sgw-muted">Pare-feu Apache par domaine · <?= $sgCount8G + $sgCountOwn ?> règles : <?= $sgCount8G ?> signatures 8G v<?= sg8gEscape($sgEngine['version'] ?? '1.5') ?> et <?= $sgCountOwn ?> règles SmallGuard</p>
    </div>
    <?php if (empty($sgEngine['ready'])): ?><span class="sgw-chip is-bad"><span class="sgw-dot" aria-hidden="true"></span>Moteur indisponible</span><?php endif; ?>
  </header>

  <?php if ($sgError !== ''): ?><div class="sgw-alert is-bad" role="alert"><i class="fas fa-circle-exclamation" aria-hidden="true"></i><div><?= sg8gEscape($sgError) ?></div></div><?php endif; ?>
  <?php if ($sgSuccess !== ''): ?><div class="sgw-alert is-ok" role="status"><i class="fas fa-circle-check" aria-hidden="true"></i><div><?= sg8gEscape($sgSuccess) ?></div></div><?php endif; ?>
  <?php if ($sgPending): ?>
    <div class="sgw-alert is-warn" role="status">
      <i class="fas fa-triangle-exclamation" aria-hidden="true"></i>
      <div class="sgw-alert-body">
        <strong><?= count($sgPending) ?> domaine(s) à réenregistrer</strong>
        <span>Ouvrez-les puis enregistrez : le fichier Apache est régénéré, vérifié puis rechargé. Tous à la fois, réglages conservés, en root : <code>/usr/local/hestia/bin/v-smallguard8g reapply</code></span>
      </div>
      <div class="sgw-alert-links">
      <?php foreach ($sgPending as $pending):
          $pendingUrl = $base . '?' . http_build_query(['user'=>$pending['user'] ?? '', 'domain'=>$pending['domain'] ?? '', 'tab'=>'protection']); ?>
        <a class="sgw-pill-link" href="<?= sg8gEscape($pendingUrl) ?>"><?= sg8gEscape($pending['domain'] ?? '') ?> <small><?= ($pending['reapply_reason'] ?? '') === 'db_alias' ? 'alias phpMyAdmin modifié' : (($pending['reapply_reason'] ?? '') === 'nginx_pma' ? 'phpMyAdmin passé à nginx' : (($pending['reapply_reason'] ?? '') === 'nginx_error_page' ? 'pages d’erreur nginx' : sg8gEscape(($pending['generator_version'] ?? '') ?: 'ancienne version'))) ?></small></a>
      <?php endforeach; ?>
      </div>
    </div>
  <?php endif; ?>

  <nav class="sgw-tabs" aria-label="Sections SmallGuard">
    <?php foreach ($tabs as $key => [$url, $icon, $label]): ?>
      <a class="sgw-tab" href="<?= sg8gEscape($url) ?>"<?= $sgTab === $key ? ' aria-current="page"' : '' ?>><i class="fas <?= $icon ?>" aria-hidden="true"></i><?= sg8gEscape($label) ?><?php if ($key === 'activity' && $statTotal > 0): ?><span class="sgw-count"><?= $sgFmt($statTotal) . $statPlus ?></span><?php endif; ?></a>
    <?php endforeach; ?>
  </nav>

  <?php if ($sgTab === 'protection'):
      $sgFresh = count(array_filter($domainsOk, static fn(array $d): bool => !empty($d['active']) && empty($d['needs_reapply'])));
      $sgUnprotected = count($domainsOk) - $protectedCount;
      $sgTopRule = (string) ($statTop[0]['id'] ?? '');
      sg8gKpis([
          ['tone' => $sgUnprotected ? 'warn' : 'ok', 'icon' => 'fa-shield-halved', 'value' => $protectedCount . ' / ' . count($domainsOk), 'label' => 'domaines protégés',
           'note' => $sgUnprotected ? $sgUnprotected . ' sans protection' : 'tous les domaines Apache'],
          ['tone' => 'bad', 'icon' => 'fa-ban', 'value' => $sgFmt($statTotal) . $statPlus, 'label' => 'blocages en 24 h', 'note' => $sgFmt($statIps) . ' IP distinctes', 'href' => $activityAllUrl, 'title' => 'Voir l’activité de tous les domaines'],
          ['tone' => $sgPending ? 'warn' : 'ok', 'icon' => 'fa-file-circle-check', 'value' => $sgFresh . ' / ' . $protectedCount, 'label' => 'configurations à jour',
           'note' => $sgPending ? count($sgPending) . ' à réenregistrer' : 'générateur v' . $sgVersion],
          $sgTopRule !== ''
              ? ['tone' => 'info', 'icon' => 'fa-fingerprint', 'value' => $sgTopRule, 'label' => 'signature la plus déclenchée', 'note' => $sgFmt((int) ($statTop[0]['count'] ?? 0)) . ' fois · ' . ($statTop[0]['name'] ?? ''),
                 'href' => $base . '?' . http_build_query($siteParams + ['tab' => 'activity', 'scope' => 'all', 'rule' => $sgTopRule]) . '#sgw-journal', 'title' => 'Voir ces blocages dans le journal']
              : ['tone' => 'info', 'icon' => 'fa-fingerprint', 'value' => '—', 'label' => 'signature la plus déclenchée', 'note' => 'aucun blocage en 24 h'],
      ]);
      // Un domaine : pas de liste ; jusqu'à 8 : rangée compacte ; au-delà : colonne avec recherche.
      $sgListMode = count($domainsOk) > 8 ? 'side' : (count($domainsOk) > 1 ? 'strip' : 'none'); ?>
  <?php if ($sgSelected): ?>
  <form id="sgw-form" class="sgw-form" method="post" action="<?= sg8gEscape($protectionUrl) ?>" data-sgw-form<?= ($prefilled || $sgAddedDefaults || $sgAddedSkips) ? ' data-sgw-prefilled' : '' ?>>
    <input type="hidden" name="token" value="<?= sg8gEscape($_SESSION['token'] ?? '') ?>">
    <input type="hidden" name="action" value="save">
    <input type="hidden" name="user" value="<?= sg8gEscape($sgSelected['user']) ?>">
    <input type="hidden" name="domain" value="<?= sg8gEscape($sgSelected['domain']) ?>">
  <?php endif; ?>
  <div class="sgw-layout is-<?= $sgListMode ?>">
    <?php if ($sgListMode !== 'none'): ?>
    <aside class="sgw-card sgw-domains" aria-label="Domaines">
      <?php if ($sgListMode === 'side'): ?>
      <div class="sgw-domains-head">
        <div class="sgw-row-between"><h2>Domaines</h2><span class="sgw-muted"><?= count($domainsOk) ?> recensés</span></div>
        <label class="sgw-search"><i class="fas fa-magnifying-glass" aria-hidden="true"></i><span class="sgw-sr">Rechercher un domaine ou un compte</span>
          <input type="search" class="form-control" placeholder="Domaine ou compte" data-sgw-domain-search form="sgw-search-only"></label>
        <div class="sgw-filters" role="group" aria-label="Filtrer les domaines" data-sgw-js-only hidden>
          <button type="button" class="sgw-filter" data-sgw-filter="all" aria-pressed="true">Tous <span><?= count($domainsOk) ?></span></button>
          <?php foreach ($stateCounts as $state => $n): if ($n === 0) { continue; } ?>
            <button type="button" class="sgw-filter" data-sgw-filter="<?= $state ?>" aria-pressed="false"><?= sg8gEscape($state === 'ok' ? 'Protégés' : ($state === 'off' ? 'Inactifs' : $stateLabels[$state])) ?> <span><?= $n ?></span></button>
          <?php endforeach; ?>
        </div>
      </div>
      <?php else: ?>
      <h2 class="sgw-strip-title">Domaines</h2>
      <?php endif; ?>
      <ul class="sgw-domain-list">
        <?php foreach ($domainsOk as $d):
            $key = ($d['user'] ?? '') . '/' . ($d['domain'] ?? '');
            $state = sg8gState($d);
            $url = $base . '?' . http_build_query(['user'=>$d['user'] ?? '', 'domain'=>$d['domain'] ?? '', 'tab'=>'protection']);
            $hits = (int) ($statDomains[$d['domain'] ?? ''] ?? 0);
            $current = $key === $selectedKey; ?>
          <li data-sgw-state="<?= $state ?>" data-sgw-search="<?= sg8gEscape(strtolower(($d['domain'] ?? '') . ' ' . ($d['user'] ?? ''))) ?>">
            <a class="sgw-domain" href="<?= sg8gEscape($url) ?>"<?= $current ? ' aria-current="page"' : '' ?>>
              <span class="sgw-state-dot is-<?= $state ?>" title="<?= sg8gEscape($stateLabels[$state]) ?>"><span class="sgw-sr"><?= sg8gEscape($stateLabels[$state]) ?></span></span>
              <span class="sgw-domain-main"><strong><?= sg8gEscape($d['domain'] ?? '') ?></strong><small><?= sg8gEscape($d['user'] ?? '') ?></small></span>
              <span class="sgw-domain-hits"><?= $state === 'off' ? 'non filtré' : $sgFmt($hits) . '<small> / 24 h</small>' ?></span>
            </a>
          </li>
        <?php endforeach; ?>
        <li class="sgw-empty" data-sgw-no-match hidden>Aucun domaine ne correspond.</li>
      </ul>
    </aside>
    <?php endif; ?>

    <?php if (!$sgSelected): ?>
      <section class="sgw-card sgw-pad">Aucun domaine Apache disponible.</section>
    <?php else: $selState = sg8gState($sgSelected); ?>
    <section class="sgw-card sgw-editor" aria-label="Réglages du domaine">
      <div class="sgw-editor-head">
        <div>
          <div class="sgw-title-line"><h2 class="sgw-h-lg"><?= sg8gEscape($sgSelected['domain']) ?></h2><span class="sgw-chip is-<?= $selState ?>"><?= sg8gEscape($stateLabels[$selState]) ?></span></div>
          <p class="sgw-muted">Compte <?= sg8gEscape($sgSelected['user']) ?><?php if (!empty($sgSelected['generator_version'])): ?> · générateur <?= sg8gEscape($sgSelected['generator_version']) ?><?php endif; ?> · <strong><?= $sgCountActive ?></strong> règles <?= $active ? 'actives' : 'prévues' ?> sur <?= $sgCount8G + $sgCountOwn ?></p>
        </div>
        <label class="sgw-switch-row sgw-main-switch">
          <span><strong>Protection</strong><small>HTTP et HTTPS</small></span>
          <input type="checkbox" class="sgw-switch-input" role="switch" name="enabled" value="1" <?= $active ? 'checked' : '' ?> data-sgw-enabled data-sgw-was="<?= $active ? '1' : '0' ?>">
          <span class="sgw-switch" aria-hidden="true"></span>
        </label>
      </div>
      <div class="sgw-alert is-bad sgw-editor-alert" role="alert" data-sgw-off-warning hidden>
        <i class="fas fa-circle-exclamation" aria-hidden="true"></i>
        <div><strong>La protection sera retirée à l’enregistrement.</strong> Les deux inclusions Apache du domaine sont supprimées ; le journal est conservé.</div>
      </div>
      <?php if ($sgAddedDefaults || $sgAddedSkips): ?><div class="sgw-alert is-warn sgw-editor-alert"><i class="fas fa-circle-info" aria-hidden="true"></i><div>Mise à jour :<?php if ($sgAddedDefaults): ?> <strong><?= count($sgAddedDefaults) ?> nouvelle(s) protection(s) cochée(s)</strong> (<?= sg8gEscape(implode(', ', array_map(static fn(string $k): string => $sgOptionMeta[$k][1] ?? $k, $sgAddedDefaults))) ?>)<?php endif; ?><?php if ($sgAddedDefaults && $sgAddedSkips): ?> ;<?php endif; ?><?php if ($sgAddedSkips): ?> <strong><?= sg8gEscape(implode(', ', $sgAddedSkips)) ?></strong> désactivée(s) (faux positifs sur des recherches et des jetons de paiement ; reprises par SG-LFI et SG-RCE)<?php endif; ?>. Enregistrez pour les appliquer.</div></div><?php endif; ?>

      <div class="sgw-sections" data-sgw-options>
        <?php foreach ($sgGroupMeta as $groupKey => [$title, $desc]):
            if (empty($sgGrouped[$groupKey])) { continue; } ?>
          <section class="sgw-section">
            <div class="sgw-section-head"><h3><?= sg8gEscape($title) ?></h3><p class="sgw-muted"><?= sg8gEscape($desc) ?></p></div>
            <ul class="sgw-switch-list">
              <?php foreach ($sgGrouped[$groupKey] as $key => [, $label, $hint, $tag]): ?>
                <li>
                  <label class="sgw-switch-row">
                    <span><strong><?= sg8gEscape($label) ?></strong><?php if ($tag !== ''): ?><em class="sgw-flag <?= $tag === 'Recommandé' ? 'is-ok' : 'is-warn' ?>"><?= sg8gEscape($tag) ?></em><?php endif; ?><?php if ($hint !== ''): ?><small><?= sg8gEscape($hint) ?></small><?php endif; ?><?php if ($key === 'block_pma' && !empty($sgEngine['pma_nginx'])): ?><small><i class="fas fa-server" aria-hidden="true"></i> Servi par nginx (HestiaCP 1.10.11) : bloqué par nginx et Apache, refus absents de l’onglet Activité.</small><?php endif; ?><?php if ($key === 'block_pma' && $sgPmaWarn): ?><small class="sgw-opt-warn"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i> Domaine du panneau : le bouton phpMyAdmin de HestiaCP ne fonctionnera plus.</small><?php endif; ?></span>
                    <input type="checkbox" class="sgw-switch-input" role="switch" name="options[]" value="<?= sg8gEscape($key) ?>" data-default="<?= in_array($key, $sgDefaults, true) ? '1' : '0' ?>" <?= in_array($key, $selectedOptions, true) ? 'checked' : '' ?>>
                    <span class="sgw-switch" aria-hidden="true"></span>
                  </label>
                </li>
              <?php endforeach; ?>
            </ul>
          </section>
        <?php endforeach; ?>
      </div>

        <details class="sgw-advanced"<?= ($prefilled || $exceptionLines) ? ' open' : '' ?>>
          <summary><span><strong>Réglages avancés 8G</strong><small><?= count($sgGroups) - count($excluded) ?> groupes chargés · <?= count($disabledRules) ?> signature(s) désactivée(s) · <?= count($exceptionLines) ?> exception(s)</small></span><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
          <div class="sgw-advanced-body">
            <?php if ($prefilled): ?><div class="sgw-alert is-warn"><i class="fas fa-circle-info" aria-hidden="true"></i><div>Exception préparée depuis le journal : vérifiez-la puis <strong>enregistrez</strong> pour l’appliquer.</div></div><?php endif; ?>
            <div>
              <h4 class="sgw-overline">Groupes 8G exclus de ce domaine</h4>
              <div class="sgw-toggle-pills">
                <?php foreach ($sgGroups as $key => $name): ?>
                  <label class="sgw-pill-check"><input type="checkbox" name="skip[]" value="<?= sg8gEscape($key) ?>" <?= in_array($key, $excluded, true) ? 'checked' : '' ?>><span><?= sg8gEscape($name) ?><?php if (isset($groupCounts[$key])): ?> <small><?= (int) $groupCounts[$key] ?></small><?php endif; ?></span></label>
                <?php endforeach; ?>
              </div>
              <p class="sgw-muted">Cocher un groupe l’exclut ; toutes les autres signatures restent actives.</p>
            </div>

            <div data-sgw-list="skip_rules">
              <h4 class="sgw-overline">Signatures désactivées</h4>
              <div class="sgw-chips" data-sgw-items>
                <?php foreach ($disabledRules as $id): ?>
                  <span class="sgw-rule-chip" data-sgw-line="<?= sg8gEscape($id) ?>"><code><?= sg8gEscape($id) ?></code><?php if (!empty($ruleNames[$id])): ?><small><?= sg8gEscape($ruleNames[$id]) ?></small><?php endif; ?><button type="button" class="sgw-icon-btn" data-sgw-remove aria-label="Réactiver <?= sg8gEscape($id) ?>"><i class="fas fa-xmark" aria-hidden="true"></i></button></span>
                <?php endforeach; ?>
              </div>
              <div class="sgw-add" data-sgw-js-only hidden>
                <label class="sgw-sr" for="sgw-skip-add">Signature à désactiver</label>
                <select id="sgw-skip-add" class="form-select" data-sgw-field>
                  <?php foreach ($sgCatalogue as $item): if (!is_array($item) || !str_starts_with((string) ($item['id'] ?? ''), '8G-')) { continue; } ?>
                    <option value="<?= sg8gEscape($item['id']) ?>"><?= sg8gEscape($item['id'] . ' · ' . ($item['name'] ?? '')) ?></option>
                  <?php endforeach; ?>
                </select>
                <button type="button" class="sgw-btn" data-sgw-add><i class="fas fa-plus" aria-hidden="true"></i> Désactiver</button>
              </div>
              <div class="sgw-fallback"><label for="sg-disabled-rules">Signatures 8G désactivées (une par ligne)</label>
                <textarea id="sg-disabled-rules" name="skip_rules" class="form-control" rows="3" maxlength="3200" spellcheck="false" data-sgw-target><?= sg8gEscape(implode("\n", $disabledRules)) ?></textarea></div>
            </div>

            <div data-sgw-list="rule_exceptions">
              <div class="sgw-row-between sgw-wrap"><h4 class="sgw-overline">Exceptions ciblées</h4><span class="sgw-muted">Une signature, une méthode, un chemin exact · 24 au maximum</span></div>
              <div class="sgw-table-box">
                <table class="sgw-table">
                  <thead><tr><th>Signature</th><th>Méthode</th><th>Chemin exact</th><th><span class="sgw-sr">Actions</span></th></tr></thead>
                  <tbody data-sgw-items>
                    <?php foreach ($exceptionLines as $line): [$r, $m, $p] = array_pad(explode('|', $line, 3), 3, ''); ?>
                      <tr data-sgw-line="<?= sg8gEscape($line) ?>">
                        <td><code><?= sg8gEscape($r) ?></code><?php if (!empty($ruleNames[$r])): ?><small><?= sg8gEscape($ruleNames[$r]) ?></small><?php endif; ?></td>
                        <td><span class="sgw-method"><?= sg8gEscape($m === '*' ? 'Toutes' : $m) ?></span></td>
                        <td><code><?= sg8gEscape($p) ?></code></td>
                        <td><button type="button" class="sgw-icon-btn" data-sgw-remove aria-label="Supprimer l’exception <?= sg8gEscape($p) ?>"><i class="fas fa-trash-can" aria-hidden="true"></i></button></td>
                      </tr>
                    <?php endforeach; ?>
                  </tbody>
                  <tfoot data-sgw-js-only hidden><tr>
                    <td><label class="sgw-sr" for="sgw-ex-rule">Signature</label><select id="sgw-ex-rule" class="form-select" data-sgw-field>
                      <?php foreach ($sgCatalogue as $item): if (!is_array($item) || !preg_match('/^(8G|SG)-/', (string) ($item['id'] ?? ''))) { continue; } ?>
                        <option value="<?= sg8gEscape($item['id']) ?>"><?= sg8gEscape($item['id']) ?></option>
                      <?php endforeach; ?></select></td>
                    <td><label class="sgw-sr" for="sgw-ex-method">Méthode</label><select id="sgw-ex-method" class="form-select" data-sgw-field>
                      <?php foreach ($sgMethods as $m): ?><option value="<?= $m ?>"><?= $m === '*' ? 'Toutes' : $m ?></option><?php endforeach; ?></select></td>
                    <td><label class="sgw-sr" for="sgw-ex-path">Chemin exact</label><input id="sgw-ex-path" class="form-control sgw-mono" type="text" placeholder="/chemin/exact" maxlength="180" data-sgw-field></td>
                    <td><button type="button" class="sgw-btn" data-sgw-add>Ajouter</button></td>
                  </tr></tfoot>
                </table>
              </div>
              <p class="sgw-field-error" data-sgw-error hidden></p>
              <div class="sgw-fallback"><label for="sg-exceptions">Exceptions exactes : REGLE|METHODE|/chemin (max. 24)</label>
                <textarea id="sg-exceptions" name="rule_exceptions" class="form-control" rows="5" maxlength="6500" spellcheck="false" placeholder="8G-URI-001|POST|/webhook/callback" data-sgw-target><?= sg8gEscape(implode("\n", $exceptionLines)) ?></textarea></div>
            </div>
          </div>
        </details>

      <div class="sgw-savebar" data-sgw-savebar>
        <span><strong data-sgw-dirty>Aucune modification</strong><small>Vérification Apache avant rechargement, retour arrière automatique</small></span>
        <div class="sgw-savebar-actions"><a class="sgw-btn is-ghost" href="<?= sg8gEscape($protectionUrl) ?>">Annuler</a><button class="sgw-btn is-primary" type="submit">Enregistrer</button></div>
      </div>
    </section>
    <?php endif; ?>
  </div>
  <?php if ($sgSelected): ?></form><?php endif; ?>

  <?php elseif ($sgTab === 'activity'):
      // Domaines les plus ciblés (vue globale) : lien vers la vue du domaine, compte HestiaCP retrouvé.
      $sgTopDomains = [];
      if (!$sgSiteScope) {
          arsort($statDomains);
          foreach (array_slice($statDomains, 0, 5, true) as $sgTopDomain => $sgTopCount) {
              foreach ($domainsOk as $d) {
                  if (($d['domain'] ?? null) === $sgTopDomain) { $sgTopDomains[] = [$d['user'] ?? '', (string) $sgTopDomain, (int) $sgTopCount]; break; }
              }
          }
      }
      $sgDomainMax = max(1, (int) ($sgTopDomains[0][2] ?? 1)); ?>
  <div class="sgw-bar">
  <?php $sgIpSearch(); ?>
  <?php if (!empty($sgSelected) && count($domainsOk) > 1): ?>
    <nav class="sgw-scope" aria-label="Portée de l'activité">
      <a href="<?= sg8gEscape($activityUrl) ?>"<?= $sgSiteScope ? ' aria-current="page"' : '' ?>><i class="fas fa-globe" aria-hidden="true"></i><?= sg8gEscape($sgSelected['domain'] ?? '') ?></a>
      <a href="<?= sg8gEscape($activityAllUrl) ?>"<?= $sgSiteScope ? '' : ' aria-current="page"' ?>><i class="fas fa-server" aria-hidden="true"></i>Tous les domaines</a>
    </nav>
  <?php endif; ?>
  </div>
  <?php $sgPeak = $statTotal > 0 ? $statMax : 0;
  sg8gKpis([
      ['tone' => 'bad', 'icon' => 'fa-ban', 'value' => $sgFmt($statTotal) . $statPlus, 'label' => 'blocages en 24 h', 'note' => $sgSiteScope ? (string) ($sgSelected['domain'] ?? '') : 'tous les domaines'],
      ['tone' => 'warn', 'icon' => 'fa-user-secret', 'value' => $sgFmt($statIps), 'label' => 'IP distinctes', 'note' => 'à l’origine des blocages'],
      $sgSiteScope
          ? ['tone' => 'info', 'icon' => 'fa-fingerprint', 'value' => $sgFmt((int) ($sgStats['unique_rules'] ?? 0)), 'label' => 'signatures déclenchées', 'note' => 'sur ' . ($sgCount8G + $sgCountOwn) . ' règles']
          : ['tone' => 'info', 'icon' => 'fa-globe', 'value' => $sgFmt(count($statDomains)), 'label' => 'domaines ciblés', 'note' => 'sur ' . count($domainsOk)],
      ['tone' => 'info', 'icon' => 'fa-chart-column', 'value' => $sgFmt($sgPeak), 'label' => 'blocages au plus fort', 'note' => 'sur une heure'],
  ]); ?>
  <section class="sgw-card sgw-pad" aria-labelledby="sgw-hours-title">
    <h2 id="sgw-hours-title">Blocages par heure<span class="sgw-sr">, <?= $sgSiteScope ? sg8gEscape($sgSelected['domain'] ?? '') : 'tous domaines' ?></span></h2>
      <div class="sgw-histogram" role="img" aria-label="Blocages par heure sur 24 heures : <?= $statTotal ?> au total, maximum <?= $statMax === 1 && $statTotal === 0 ? 0 : $statMax ?> sur une heure">
        <?php foreach ($statHourly as $v): ?><span style="height:<?= max(2, (int) round($v / $statMax * 100)) ?>%"<?= $v === $statMax && $v > 0 ? ' class="is-peak"' : '' ?> title="<?= $v ?>"></span><?php endforeach; ?>
      </div>
      <div class="sgw-axis" aria-hidden="true"><span>il y a 24 h</span><span>il y a 12 h</span><span>maintenant</span></div>
  </section>
  <div class="sgw-split is-stretch">
    <?php if ($sgSiteScope): ?>
    <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-top-rules">
      <h2 id="sgw-top-rules">Signatures les plus déclenchées</h2>
      <?php if (!$statTop): ?><p class="sgw-empty">Aucun blocage sur la période.</p><?php endif; ?>
      <ol class="sgw-top is-ranked">
        <?php foreach ($statTop as $t): if (!is_array($t) || !is_string($t['id'] ?? null) || !preg_match('/^[A-Z0-9_-]{2,40}$/D', $t['id'])) { continue; } ?>
          <li><a href="<?= sg8gEscape($base . '?' . http_build_query($siteParams + ['tab'=>'activity', 'rule'=>$t['id']] + $scopeParams)) ?>#sgw-journal"<?= $sgFilterRule === $t['id'] ? ' aria-current="true"' : '' ?>>
            <span class="sgw-row-between"><span><code><?= sg8gEscape($t['id']) ?></code> <small><?= sg8gEscape($t['name'] ?? '') ?></small></span><strong><?= $sgFmt((int) ($t['count'] ?? 0)) ?></strong></span>
            <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round((int) ($t['count'] ?? 0) / $topMax * 100) ?>%"></span></span>
          </a></li>
        <?php endforeach; ?>
      </ol>
    </section>
    <?php else: ?>
    <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-top-domains">
      <h2 id="sgw-top-domains">Domaines les plus ciblés</h2>
      <?php if (!$sgTopDomains): ?><p class="sgw-empty">Aucun blocage sur la période.</p><?php endif; ?>
      <ol class="sgw-top is-ranked">
          <?php foreach ($sgTopDomains as [$sgTopUser, $sgTopDomain, $sgTopCount]): ?>
            <li><a href="<?= sg8gEscape($base . '?' . http_build_query(['user'=>$sgTopUser, 'domain'=>$sgTopDomain, 'tab'=>'activity'])) ?>" title="Ouvrir l’activité de <?= sg8gEscape($sgTopDomain) ?>">
              <span class="sgw-row-between"><span><?= sg8gEscape($sgTopDomain) ?> <small><?= sg8gEscape($sgTopUser) ?></small></span><strong><?= $sgFmt($sgTopCount) ?></strong></span>
              <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round($sgTopCount / $sgDomainMax * 100) ?>%"></span></span>
            </a></li>
          <?php endforeach; ?>
        </ol>
    </section>
    <?php endif; ?>
    <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-top-ips">
      <h2 id="sgw-top-ips">IP les plus bloquées</h2>
      <?php if (!$statTopIps): ?><p class="sgw-empty">Aucune IP bloquée sur la période.</p><?php endif; ?>
      <ol class="sgw-top is-ranked">
        <?php foreach ($statTopIps as $t): $ip = $t['ip']; $count = (int) ($t['count'] ?? 0); ?>
          <li class="sgw-top-ip"><a href="<?= sg8gEscape($base . '?' . http_build_query($siteParams + ['tab'=>'activity', 'ip'=>$ip] + $scopeParams)) ?>#sgw-journal"<?= $sgFilterIp === $ip ? ' aria-current="true"' : '' ?> title="Filtrer le journal sur <?= sg8gEscape($ip) ?>">
            <span class="sgw-row-between"><span><code><?= sg8gEscape($ip) ?></code> <small><?= $sgSiteScope ? sg8gEscape((string) ($t['rule'] ?? '')) : (int) ($t['domains'] ?? 0) . ' domaine' . ((int) ($t['domains'] ?? 0) > 1 ? 's' : '') ?></small></span><strong><?= $sgFmt($count) ?></strong></span>
            <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round($count / $statIpMax * 100) ?>%"></span></span>
          </a><a class="sgw-icon-btn" href="<?= sg8gEscape($base . '?' . http_build_query($siteParams + ['tab'=>'bans', 'ip'=>$ip])) ?>" title="Fiche de <?= sg8gEscape($ip) ?>" aria-label="Fiche de <?= sg8gEscape($ip) ?>"><i class="fas fa-magnifying-glass" aria-hidden="true"></i></a></li>
        <?php endforeach; ?>
      </ol>
    </section>
  </div>
  <?php if (!$sgSiteScope && $statTop): ?>
  <details class="sgw-fold" id="sgw-fold-rules" data-sgw-fold="rules"<?= $sgFilterRule !== '' ? ' open' : '' ?>>
    <summary><h2>Signatures les plus déclenchées</h2><small>en tête : <?= sg8gEscape((string) ($statTop[0]['id'] ?? '')) ?></small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
    <section class="sgw-card sgw-pad" aria-label="Signatures les plus déclenchées">
      <?php if (!$statTop): ?><p class="sgw-empty">Aucun blocage sur la période.</p><?php endif; ?>
      <ol class="sgw-top is-ranked">
        <?php foreach ($statTop as $t): if (!is_array($t) || !is_string($t['id'] ?? null) || !preg_match('/^[A-Z0-9_-]{2,40}$/D', $t['id'])) { continue; } ?>
          <li><a href="<?= sg8gEscape($base . '?' . http_build_query($siteParams + ['tab'=>'activity', 'rule'=>$t['id']] + $scopeParams)) ?>#sgw-journal"<?= $sgFilterRule === $t['id'] ? ' aria-current="true"' : '' ?>>
            <span class="sgw-row-between"><span><code><?= sg8gEscape($t['id']) ?></code> <small><?= sg8gEscape($t['name'] ?? '') ?></small></span><strong><?= $sgFmt((int) ($t['count'] ?? 0)) ?></strong></span>
            <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round((int) ($t['count'] ?? 0) / $topMax * 100) ?>%"></span></span>
          </a></li>
        <?php endforeach; ?>
      </ol>
    </section>
  </details>
  <?php endif; ?>

  <?php $sgActiveFilters = count(array_filter([$sgFilterUrl, $sgFilterIp, $sgFilterRule, $sgSiteScope ? '' : $sgFilterDomain, $sgFilterSince, $sgFilterUntil], static fn($v) => $v !== '')); ?>
  <section class="sgw-card sgw-table-card" id="sgw-journal" aria-labelledby="sgw-journal-title">
    <details class="sgw-journal-head"<?= $sgActiveFilters ? ' open' : '' ?>>
      <summary><h2 id="sgw-journal-title">Journal des blocages</h2><span class="sgw-btn is-ghost"><i class="fas fa-sliders" aria-hidden="true"></i>Filtres<?= $sgActiveFilters ? ' (' . $sgActiveFilters . ')' : '' ?></span></summary>
  <form class="sgw-filter-form" method="get" action="<?= sg8gEscape($base) ?>#sgw-journal" role="search" aria-label="Filtrer le journal">
    <input type="hidden" name="tab" value="activity"><input type="hidden" name="user" value="<?= sg8gEscape($sgSelected['user'] ?? '') ?>"><input type="hidden" name="domain" value="<?= sg8gEscape($sgSelected['domain'] ?? '') ?>"><?php if (!$sgSiteScope): ?><input type="hidden" name="scope" value="all"><?php endif; ?>
    <div class="sgw-filter-grid">
      <div class="sgw-field"><label for="filter-url">Chemin</label><input id="filter-url" name="url" type="search" class="form-control" maxlength="160" value="<?= sg8gEscape($sgFilterUrl) ?>" placeholder="/.env ou /wp-content/"></div>
      <div class="sgw-field"><label for="filter-ip">IP du visiteur</label><input id="filter-ip" name="ip" type="text" class="form-control" maxlength="45" value="<?= sg8gEscape($sgFilterIp) ?>" placeholder="IPv4 ou IPv6"></div>
      <div class="sgw-field"><label for="filter-rule">Signature</label><input id="filter-rule" name="rule" type="text" class="form-control sgw-mono" maxlength="40" value="<?= sg8gEscape($sgFilterRule) ?>" placeholder="8G-QS-001"></div>
      <?php if (!$sgSiteScope): ?>
      <div class="sgw-field"><label for="filter-domain">Domaine</label><select id="filter-domain" name="filter_domain" class="form-select"><option value="">Tous les domaines</option>
        <?php foreach ($filteredDomains as $d): ?><option value="<?= sg8gEscape($d) ?>" <?= $sgFilterDomain===$d?'selected':'' ?>><?= sg8gEscape($d) ?></option><?php endforeach; ?></select></div>
      <?php endif; ?>
      <div class="sgw-field"><label for="filter-since">Du</label><input id="filter-since" name="since" type="date" class="form-control" value="<?= sg8gEscape($sgFilterSince) ?>"></div>
      <div class="sgw-field"><label for="filter-until">Au</label><input id="filter-until" name="until" type="date" class="form-control" value="<?= sg8gEscape($sgFilterUntil) ?>"></div>
    </div>
    <div class="sgw-row-between sgw-wrap">
      <span class="sgw-muted"><?= count($sgEvents) ?> événement(s) affiché(s) · 150 au maximum</span>
      <div class="sgw-actions"><a class="sgw-btn is-ghost" href="<?= sg8gEscape($sgSiteScope ? $activityUrl : $activityAllUrl) ?>">Réinitialiser</a><button class="sgw-btn is-primary" type="submit">Filtrer</button></div>
    </div>
  </form>
    </details>
    <div class="sgw-table-box">
      <table class="sgw-table">
        <caption class="sgw-sr">Derniers blocages<?= $sgSiteScope ? ' de ' . sg8gEscape($sgSelected['domain'] ?? '') : ', tous domaines' ?></caption>
        <thead><tr><th>Date</th><?php if (!$sgSiteScope): ?><th>Domaine</th><?php endif; ?><th>IP visiteur</th><th>Requête</th><th>Signature</th><th><span class="sgw-sr">Détails</span></th></tr></thead>
        <tbody>
        <?php foreach ($sgEvents as $event):
          if (!is_array($event)) { continue; }
          // Lien externe seulement pour les IP publiques ; aucune requête API sortante.
          $abuseUrl = sg8gAbuseUrl($event['ip'] ?? '');
          // La création d'une exception reste limitée au domaine sélectionné et nécessite confirmation.
          $exUrl = '';
          $eventPath = $event['url'] ?? null;
          if (($event['domaine'] ?? '') === ($sgSelected['domain'] ?? '')
              && in_array($event['regle'] ?? '', array_column($sgCatalogue, 'id'), true)
              && in_array($event['methode'] ?? '', ['GET','POST','HEAD','OPTIONS','PUT','PATCH','DELETE'], true)
              && is_string($eventPath)
              && preg_match('#^/[A-Za-z0-9_./~+\-]{1,179}$#D', $eventPath)
              && !str_starts_with($eventPath, '//')
              && !str_contains($eventPath, '/../')
              && !str_contains($eventPath, '/./')
              && !preg_match('/%2f|%5c|%00/i', $eventPath)) {
              $exUrl = $base.'?'.http_build_query($siteParams + [
                  'tab'=>'protection',
                  'exc_rule'=>$event['regle'] ?? '',
                  'exc_method'=>$event['methode'] ?? '',
                  'exc_path'=>$event['url'],
              ]);
          }
        ?>
          <tr>
            <td class="sgw-nowrap"><time datetime="<?= sg8gEscape($event['date'] ?? '') ?>" title="<?= sg8gEscape($event['date'] ?? '') ?>"><?= sg8gEscape(sg8gDateFr($event['date'] ?? '')) ?></time></td>
            <?php if (!$sgSiteScope): ?><td class="sgw-nowrap"><?= sg8gEscape($event['domaine'] ?? '') ?></td><?php endif; ?>
            <td class="sgw-nowrap"><?php if ($abuseUrl !== ''): ?><a class="sgw-ip-link" href="<?= sg8gEscape($abuseUrl) ?>" target="_blank" rel="noopener noreferrer" title="Consulter cette IP sur AbuseIPDB"><code><?= sg8gEscape($event['ip'] ?? '') ?></code><i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></a><?php else: ?><code><?= sg8gEscape($event['ip'] ?? '') ?></code><?php endif; ?></td>
            <td class="sgw-request"><span class="sgw-method<?= ($event['methode'] ?? '') === 'GET' ? '' : ' is-alt' ?>"><?= sg8gEscape($event['methode'] ?? '') ?></span><code><?= sg8gEscape($event['url'] ?? '') ?></code></td>
            <td><code><?= sg8gEscape($event['regle'] ?? '') ?></code><small><?= sg8gEscape($event['nom'] ?? '') ?></small></td>
            <td><button type="button" class="sgw-icon-btn is-boxed" aria-haspopup="dialog" aria-controls="sgw-log-dialog" aria-label="Détails du blocage" data-sgw-open-log
              data-date="<?= sg8gEscape(sg8gDateFr($event['date'] ?? '')) ?>"
              data-date-raw="<?= sg8gEscape($event['date'] ?? '') ?>"
              data-domain="<?= sg8gEscape($event['domaine'] ?? '') ?>"
              data-ip="<?= sg8gEscape($event['ip'] ?? '') ?>"
              data-abuse-url="<?= sg8gEscape($abuseUrl) ?>"
              data-rule="<?= sg8gEscape($event['regle'] ?? '') ?>"
              data-name="<?= sg8gEscape($event['nom'] ?? '') ?>"
              data-method="<?= sg8gEscape($event['methode'] ?? '') ?>"
              data-url="<?= sg8gEscape($event['url'] ?? '') ?>"
              <?php // Clé absente ou null : blocage antérieur à la V0.4.27 ; chaîne vide : règle négative. ?>
              data-match-state="<?= !isset($event['detecte']) ? 'old' : ($event['detecte'] === '' ? 'none' : 'value') ?>"
              data-match="<?= sg8gEscape((string) ($event['detecte'] ?? '')) ?>"
              data-agent="<?= sg8gEscape((string) ($event['agent'] ?? '')) ?>"
              data-exception-url="<?= sg8gEscape($exUrl) ?>"><i class="fas fa-chevron-right" aria-hidden="true"></i></button></td>
          </tr>
        <?php endforeach; ?>
        <?php if (!$sgEvents): ?><tr><td colspan="<?= $sgSiteScope ? 5 : 6 ?>" class="sgw-empty">Aucun événement enregistré pour les filtres demandés.</td></tr><?php endif; ?>
        </tbody>
      </table>
    </div>
    <div class="sgw-table-foot">
      <span class="sgw-muted"><i class="fas fa-lock" aria-hidden="true"></i> Rotation sur 30 jours. Requête complète, cookies et corps POST jamais enregistrés ; seuls le texte détecté et le User-Agent le sont.</span>
      <details class="sgw-purge-box"><summary>Gestion des journaux</summary>
        <form method="post" action="<?= sg8gEscape($activityUrl) ?>" class="sgw-purge"><input type="hidden" name="token" value="<?= sg8gEscape($_SESSION['token'] ?? '') ?>"><input type="hidden" name="action" value="purge"><label><input type="checkbox" name="confirm" value="oui" required> Confirmer la purge</label><button class="sgw-btn is-danger" type="submit">Purger</button></form>
      </details>
    </div>
  </section>

  <dialog id="sgw-log-dialog" class="sgw-drawer" aria-labelledby="sgw-log-dialog-title" aria-describedby="sgw-log-dialog-description">
    <div class="sgw-drawer-inner">
    <div class="sgw-drawer-head">
      <div>
        <span class="sgw-chip is-bad"><span class="sgw-dot" aria-hidden="true"></span>Bloqué · HTTP 403</span>
        <h2 id="sgw-log-dialog-title">Détails du blocage</h2>
        <p id="sgw-log-dialog-description" class="sgw-muted"><time id="sgw-log-date"></time></p>
      </div>
      <button type="button" class="sgw-icon-btn is-boxed" data-sgw-close-log aria-label="Fermer les détails"><i class="fas fa-xmark" aria-hidden="true"></i></button>
    </div>
    <dl class="sgw-dl">
      <div><dt>Protection déclenchée</dt><dd id="sgw-log-name"></dd></div>
      <div><dt>Domaine</dt><dd id="sgw-log-domain"></dd></div>
      <div><dt>IP du visiteur</dt><dd><code id="sgw-log-ip"></code> <a id="sgw-log-abuse" class="sgw-ip-link" target="_blank" rel="noopener noreferrer" hidden>AbuseIPDB <i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></a></dd></div>
      <div><dt>Méthode HTTP</dt><dd><code id="sgw-log-method"></code></dd></div>
      <div><dt>Identifiant de règle</dt><dd><code id="sgw-log-rule"></code></dd></div>
      <div class="is-block"><dt>Élément détecté</dt><dd><code class="sgw-path" id="sgw-log-match"></code><small class="sgw-muted" id="sgw-log-match-note" hidden></small></dd></div>
      <div class="is-block"><dt>Chemin demandé</dt><dd><code class="sgw-path" id="sgw-log-url"></code></dd></div>
      <div class="is-block"><dt>User-Agent</dt><dd><code class="sgw-path" id="sgw-log-agent"></code></dd></div>
    </dl>
    <div class="sgw-drawer-foot">
      <a id="sgw-log-exception" class="sgw-btn is-primary" href="#" hidden>Préparer une exception</a>
      <button type="button" class="sgw-btn is-ghost" data-sgw-close-log>Fermer</button>
      <p class="sgw-muted"><i class="fas fa-lock" aria-hidden="true"></i> Une exception n’autorise que cette signature, sur ce chemin exact et cette méthode.</p>
    </div>
    </div>
  </dialog>

  <?php elseif ($sgTab === 'advanced'):
      // Points contrôlés par le diagnostic : HTTPS absent n'est pas un défaut.
      $sgDiagKo = $sgDiagnostic ? count(array_filter([
          empty($sgDiagnostic['http_include']), !empty($sgDiagnostic['https_present']) && empty($sgDiagnostic['https_include']),
          empty($sgDiagnostic['rewrite_available']), empty($sgDiagnostic['headers_available'])])) : null;
      sg8gKpis([
          ['tone' => 'info', 'icon' => 'fa-list-check', 'value' => $sgFmt($sgCount8G), 'label' => 'signatures 8G', 'note' => 'v' . ($sgEngine['version'] ?? '1.5') . ' · Perishable Press'],
          ['tone' => 'info', 'icon' => 'fa-shield-halved', 'value' => $sgFmt($sgCountOwn), 'label' => 'règles SmallGuard', 'note' => 'Phenix Info'],
          $sgSelected ? ['tone' => !empty($sgSelected['active']) ? 'ok' : 'warn', 'icon' => 'fa-toggle-on', 'value' => $sgCountActive . ' / ' . ($sgCount8G + $sgCountOwn),
              'label' => !empty($sgSelected['active']) ? 'règles actives' : 'règles prévues, protection inactive', 'note' => $sgSelected['domain'] ?? ''] : null,
          $sgSelected ? ['tone' => $sgDiagKo === null ? 'warn' : ($sgDiagKo ? 'bad' : 'ok'), 'icon' => 'fa-stethoscope', 'value' => $sgDiagKo === null ? '—' : ($sgDiagKo ? (string) $sgDiagKo : 'OK'),
              'label' => $sgDiagKo ? 'point' . ($sgDiagKo > 1 ? 's' : '') . ' à corriger' : 'diagnostic Apache', 'note' => $sgDiagKo === null ? 'indisponible' : ($sgDiagKo ? 'voir le diagnostic Apache' : 'modules et inclusions')] : null,
      ]); ?>
    <div class="sgw-split is-stretch">
      <section class="sgw-card sgw-pad sgw-grow-2">
        <?php $sgOwnRules = array_values(array_filter($sgCatalogue, static fn($r): bool => is_array($r) && ($r['family'] ?? '8G') !== '8G'));
            $sgActiveOptions = !empty($sgSelected['active']) ? ($sgSelected['options'] ?? []) : [];
            // Expression longue : aperçu d'une ligne, texte complet replié (moins de défilement).
            $sgExpr = static function (string $expr): string {
                $code = '<code class="sgw-path sgw-lines">' . sg8gEscape($expr) . '</code>';
                if (mb_strlen($expr) <= 240) { return $code; }
                $lines = explode("\n", $expr);
                $main = array_values(preg_grep('/\} !/', $lines, PREG_GREP_INVERT))[0] ?? $lines[0];
                return '<details class="sgw-expr"><summary><code class="sgw-path">' . sg8gEscape(mb_substr($main, 0, 110)) . '…</code>'
                    . '<small>Voir les ' . mb_strlen($expr) . ' caractères</small></summary>' . $code . '</details>';
            }; ?>
        <div class="sgw-row-between"><div><h2>Catalogue des règles</h2><p class="sgw-muted">Références individuelles pour identifier chaque requête bloquée<?= $sgSelected ? ' · état pour ' . sg8gEscape($sgSelected['domain'] ?? '') : '' ?>.</p></div></div>
        <h3 class="sgw-catalogue-title">8G v<?= sg8gEscape($sgEngine['version'] ?? '1.5') ?> <small>Perishable Press</small></h3>
        <?php foreach ($sgGroups as $group => $title): ?>
          <details class="sgw-catalogue"><summary><span><?= sg8gEscape($title) ?></span><small><?= (int) ($groupCounts[$group] ?? 0) ?></small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
            <div class="sgw-table-box"><table class="sgw-table"><thead><tr><th>Identifiant</th><th>Nom</th><th>Expression Apache</th></tr></thead><tbody>
            <?php foreach ($sgCatalogue as $rule): if (($rule['group'] ?? '') !== $group) { continue; } ?><tr><td class="sgw-nowrap"><code><?= sg8gEscape($rule['id']) ?></code></td><td><?= sg8gEscape($rule['name']) ?></td><td><?= $sgExpr((string) ($rule['pattern'] ?? '')) ?></td></tr><?php endforeach; ?>
            </tbody></table></div></details>
        <?php endforeach; ?>
        <h3 class="sgw-catalogue-title">SmallGuard <small>Phenix Info · règles et options du module</small></h3>
        <?php foreach ($sgFamilies as $family => $title):
            $sgRows = array_filter($sgOwnRules, static fn(array $r): bool => ($r['family'] ?? '') === $family);
            if (!$sgRows) { continue; } ?>
          <details class="sgw-catalogue"><summary><span><?= sg8gEscape($title) ?></span><small><?= count($sgRows) ?></small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
            <p class="sgw-muted sgw-catalogue-source">Source : <?= sg8gEscape((string) (reset($sgRows)['source'] ?? '')) ?></p>
            <div class="sgw-table-box"><table class="sgw-table"><thead><tr><th>Identifiant</th><th>Nom</th><th>Option</th><th>Expression Apache</th></tr></thead><tbody>
            <?php foreach ($sgRows as $rule):
                $sgRuleOptions = array_filter(explode(',', (string) ($rule['option'] ?? '')));
                $sgOn = (bool) array_intersect($sgRuleOptions, $sgActiveOptions); ?>
              <tr><td class="sgw-nowrap"><code><?= sg8gEscape($rule['id']) ?></code></td><td><?= sg8gEscape($rule['name']) ?></td>
                <td><?= sg8gEscape(implode(' ou ', array_map(static fn(string $o): string => $sgOptionMeta[$o][1] ?? $o, $sgRuleOptions))) ?><?php if ($sgSelected): ?> <span class="sgw-tag <?= $sgOn ? 'is-ok' : '' ?>"><?= $sgOn ? 'Actif' : 'Inactif' ?></span><?php endif; ?></td>
                <td><?= $sgExpr((string) ($rule['pattern'] ?? '')) ?></td></tr>
            <?php endforeach; ?>
            </tbody></table></div></details>
        <?php endforeach; ?>
      </section>
      <?php if ($sgDiagnostic): ?>
      <aside class="sgw-grow-1 sgw-stack">
        <?php if ($sgDiagnostic):
            $diag = [
                ['VirtualHost HTTP', !empty($sgDiagnostic['http_include']), 'Inclusion compatible', 'Inclusion absente'],
                ['VirtualHost HTTPS', empty($sgDiagnostic['https_present']) ? null : !empty($sgDiagnostic['https_include']), 'Inclusion compatible', empty($sgDiagnostic['https_present']) ? 'Non configuré' : 'Inclusion absente'],
                ['mod_rewrite', !empty($sgDiagnostic['rewrite_available']), 'Chargé', 'Absent'],
                ['mod_headers', !empty($sgDiagnostic['headers_available']), 'Chargé', 'Absent'],
            ];
            $sgIpDiag = $sgDiagnostic['client_ip'] ?? []; ?>
        <section class="sgw-card sgw-pad">
          <h2>Diagnostic Apache</h2><p class="sgw-muted"><?= sg8gEscape($sgSelected['domain'] ?? '') ?></p>
          <ul class="sgw-checks">
            <?php foreach ($diag as [$label, $ok, $yes, $no]): ?>
              <li><i class="fas <?= $ok === null ? 'fa-circle-minus is-muted' : ($ok ? 'fa-circle-check is-ok' : 'fa-circle-xmark is-bad') ?>" aria-hidden="true"></i><span><strong><?= sg8gEscape($label) ?></strong><small><?= sg8gEscape($ok ? $yes : $no) ?></small></span></li>
            <?php endforeach; ?>
            <li><i class="fas fa-location-dot is-muted" aria-hidden="true"></i><span><strong>IP réelle du visiteur</strong><small><?= sg8gEscape($sgIpDiag['message'] ?? 'Diagnostic indisponible.') ?></small></span></li>
          </ul>
          <p class="sgw-muted">SmallGuard journalise l'IP fournie par Apache (%a, après mod_remoteip), jamais un en-tête brut.</p>
        </section>
        <?php endif; ?>
      </aside>
      <?php endif; ?>
    </div>
  <?php elseif ($sgTab === 'bans'): ?>
    <?php require __DIR__ . '/bans.php'; ?>
  <?php elseif ($sgTab === 'autoban'): ?>
    <?php require __DIR__ . '/autoban.php'; ?>
  <?php elseif ($sgTab === 'info'): ?>
    <?php require __DIR__ . '/info.php'; ?>
  <?php endif; ?>

  <footer class="sgw-footer"><strong>SmallGuard 8G v<?= sg8gEscape($sgVersion) ?></strong><span aria-hidden="true">·</span><a href="https://www.phenixinfo.fr/" target="_blank" rel="noopener noreferrer">Phenix Info</a><span aria-hidden="true">·</span><a href="https://smallguard.fr/" target="_blank" rel="noopener noreferrer">SmallGuard.fr</a><span aria-hidden="true">·</span><a href="https://perishablepress.com/8g-firewall/" target="_blank" rel="noopener noreferrer">8G Firewall © Jeff Starr</a></footer>
</main>

<script defer src="/plugins/smallguard8g/ui.js?v=<?= rawurlencode($sgVersion) ?>"></script>
