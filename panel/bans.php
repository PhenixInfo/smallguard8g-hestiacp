<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Onglet « Bannissements » : vue globale du serveur (pare-feu HestiaCP, listes IP, Fail2ban, SmallGuard).
// Lecture seule, sauf le débannissement : POST, jeton HestiaCP, confirmation, IP validée deux fois.
$sgB = is_array($sgBans) ? $sgBans : [];
$sgBH = is_array($sgB['history'] ?? null) ? $sgB['history'] : [];
$sgBNow = is_int($sgB['now'] ?? null) ? $sgB['now'] : time();
$sgBWeek = $sgBansPeriod === 168;
$sgBPeriod = $sgBWeek ? ['period' => '7d'] : [];
$sgBUrl = static fn(array $extra = []): string => $base . '?' . http_build_query($siteParams + ['tab' => 'bans'] + $extra);
$sgBIpUrl = static fn(string $ip): string => $sgBUrl($sgBPeriod + ['ip' => $ip]) . '#sgw-ip';
$sgBNum = static fn($n): string => is_int($n) ? number_format($n, 0, ',', "\u{202F}") : '—';
// Heures dans le fuseau du serveur (celui des journaux), pas dans celui du PHP du panneau, souvent UTC.
try { $sgBZone = new DateTimeZone((string) ($sgB['timezone'] ?? '')); } catch (Throwable $e) { $sgBZone = new DateTimeZone(date_default_timezone_get()); }
$sgBDate = static fn(string $format, int $ts): string => (new DateTimeImmutable('@' . $ts))->setTimezone($sgBZone)->format($format);
$sgBTime = static fn($ts): string => is_int($ts) ? $sgBDate('d/m H:i', $ts) : '—';
$sgBLeft = static function ($until) use ($sgBNow): string {
    if ($until === 'permanent') { return 'permanent'; }
    if (!is_int($until)) { return '—'; }
    $left = $until - $sgBNow;
    if ($left <= 0) { return 'expiré'; }
    if ($left < 3600) { return (int) ceil($left / 60) . ' min'; }
    if ($left < 172800) { return intdiv($left, 3600) . ' h ' . str_pad((string) intdiv($left % 3600, 60), 2, '0', STR_PAD_LEFT); }
    return intdiv($left, 86400) . ' j';
};
$sgBStill = static function ($until) use ($sgBLeft): string {
    $left = $sgBLeft($until);
    return in_array($left, ['permanent', 'expiré'], true) ? 'ban ' . $left : ($left === '—' ? 'durée inconnue' : 'encore ' . $left);
};
// Source d'un ban : bans précédents (récidive), puis signature, requête ou service en cause.
$sgBSource = static function ($source, string $area = ''): string {
    $source = is_array($source) ? $source : [];
    $prior = [];
    foreach ((array) ($source['jails'] ?? []) as $jail => $n) { $prior[] = $jail . ' ×' . (int) $n; }
    $parts = array_filter([$prior ? 'Après ' . implode(', ', $prior) : '', (string) ($source['text'] ?? '')], static fn($v) => $v !== '');
    return $parts ? implode(' · ', $parts) : $area;
};
$sgBIp = static fn($ip): bool => is_string($ip) && filter_var(explode('/', $ip)[0], FILTER_VALIDATE_IP) !== false;
$sgBCurrent = array_values(array_filter(is_array($sgB['current'] ?? null) ? $sgB['current'] : [], static fn($r) => is_array($r) && $sgBIp($r['ip'] ?? null)));
$sgBLists = array_values(array_filter(is_array($sgB['lists'] ?? null) ? $sgB['lists'] : [], 'is_array'));
$sgBChains = array_values(array_filter(is_array($sgB['chains'] ?? null) ? $sgB['chains'] : [], 'is_array'));
$sgBListEntries = array_sum(array_map(static fn($l) => (int) ($l['entries'] ?? 0), $sgBLists));
$sgBListMax = max(1, ...array_map(static fn($l) => (int) ($l['entries'] ?? 0), $sgBLists ?: [[]]));
// Listes triées par paquets rejetés : la première est celle qui bloque le plus.
usort($sgBLists, static fn($a, $b) => ((int) ($b['packets'] ?? 0)) <=> ((int) ($a['packets'] ?? 0)));
$sgBListHits = max(0, ...array_map(static fn($l) => (int) ($l['packets'] ?? 0), $sgBLists ?: [[]]));
// Totaux du tableau des listes : mêmes chiffres que le compteur « Listes IP ».
$sgBListPackets = array_sum(array_map(static fn($l) => (int) ($l['packets'] ?? 0), $sgBLists));
$sgBListBytes = array_sum(array_map(static fn($l) => (int) ($l['bytes'] ?? 0), $sgBLists));
$sgBListLoaded = count(array_filter($sgBLists, static fn($l) => is_int($l['entries'] ?? null)));
$sgBBuckets = array_map('intval', is_array($sgBH['buckets'] ?? null) ? $sgBH['buckets'] : []);
$sgBMax = max(1, ...($sgBBuckets ?: [0]));
$sgBJails = array_values(array_filter(is_array($sgBH['top_jails'] ?? null) ? $sgBH['top_jails'] : [], 'is_array'));
$sgBJailMax = max(1, ...array_map(static fn($j) => (int) ($j['bans'] ?? 0), $sgBJails ?: [[]]));
// Bans en cours par jail (base Fail2ban) pour la carte des jails.
$sgBJailNow = [];
foreach ($sgBCurrent as $row) {
    foreach ((array) ($row['jails'] ?? []) as $jail) { $sgBJailNow[(string) $jail] = ($sgBJailNow[(string) $jail] ?? 0) + 1; }
}
$sgBGuard = is_array($sgB['smallguard'] ?? null) ? $sgB['smallguard'] : null;
$sgBLabel = $sgBWeek ? '7 jours' : '24 h';
$sgBKinds = ['blacklist' => 'Liste noire HestiaCP', 'country' => 'Pays', 'url' => 'Téléchargée', 'script' => 'Script', 'file' => 'Fichier',
             'fail2ban' => 'Fail2ban (action ipset) · hors HestiaCP', 'other' => 'Hors HestiaCP'];
$sgBL = is_array($sgBanLookup) ? $sgBanLookup : [];
$sgBLBanned = $sgBL && (!empty($sgBL['chains']) || !empty($sgBL['jails']));
// Durée Fail2ban lisible : findtime en secondes.
$sgBDur = static function ($s): string {
    if (!is_int($s) || $s <= 0) { return '—'; }
    foreach ([604800 => ' sem', 86400 => ' j', 3600 => ' h', 60 => ' min'] as $size => $unit) {
        if ($s >= $size && $s % $size === 0) { return intdiv($s, $size) . $unit; }
    }
    return $s >= 3600 ? round($s / 3600, 1) . ' h' : (int) ceil($s / 60) . ' min';
};
$sgBLDetect = array_values(array_filter((array) ($sgBL['detections'] ?? []), static fn($d) => is_array($d) && (int) ($d['count'] ?? 0) > 0));
$sgBLExempt = array_values(array_map('strval', array_filter((array) ($sgBL['exempt'] ?? []), 'is_string')));
// Listes IP : coupent-elles réellement l'accès web ?
$sgBLList = is_array($sgBL['list_state'] ?? null) ? $sgBL['list_state'] : [];
$sgBLListState = (string) ($sgBLList['state'] ?? 'none');
// État : bannie, bloquée par une liste, exemptée partout, listée sans blocage, sous surveillance (détections en cours), sinon non bannie.
[$sgBLState, $sgBLLabel] = $sgBLBanned ? ['is-bad', 'Bannie']
    : ($sgBLListState === 'blocked' ? ['is-bad', 'Bloquée par liste IP']
    : (!empty($sgBL['exempt_all']) ? ['is-off', 'Exemptée (ignoreip)']
    : ($sgBLListState === 'unblocked' ? ['is-warn', 'Listée, non bloquée']
    : (array_filter($sgBLDetect, static fn($d) => empty($d['ignored'])) ? ['is-warn', 'Sous surveillance'] : ['is-ok', 'Non bannie']))));
$sgBNear = array_values(array_filter(is_array($sgBH['near'] ?? null) ? $sgBH['near'] : [], static fn($d) => is_array($d) && $sgBIp($d['ip'] ?? null)));
?>
<?php
$sgBNet = is_array($sgB['network'] ?? null) ? $sgB['network'] : [];
$sgBBytes = static function ($n): string {
    if (!is_int($n)) { return '—'; }
    foreach (['Go' => 1 << 30, 'Mo' => 1 << 20, 'Ko' => 1 << 10] as $unit => $size) {
        if ($n >= $size) { return number_format($n / $size, $n >= 10 * $size ? 0 : 1, ',', "\u{202F}") . ' ' . $unit; }
    }
    return $n . ' o';
};
$sgBKindMeta = ['policy' => ['Ports fermés', 'Politique DROP : aucune règle ne laisse passer'],
                'rules' => ['Règles pare-feu', 'Règles DROP/REJECT de Serveur › Pare-feu'],
                'ipset' => ['Listes IP', 'Règles « match-set » des listes ipset'],
                'fail2ban' => ['Fail2ban', 'Chaînes fail2ban-* (IP bannies)']];
$sgBNetTotal = (int) ($sgBNet['total']['packets'] ?? 0);
$sgBPkt = static fn(string $k): int => (int) ($sgBNet[$k]['packets'] ?? 0);
$sgBListActive = count(array_filter($sgBLists, static fn($l) => is_int($l['entries'] ?? null) && empty($l['suspended'])));
$sgBHealth = array_values(array_filter((array) ($sgB['health'] ?? []), 'is_array'));
$sgBTotalNow = (int) ($sgB['current_total'] ?? 0);
$sgBTopLists = array_values(array_filter(array_slice($sgBLists, 0, 5), static fn($l) => (int) ($l['packets'] ?? 0) > 0));
?>
<div class="sgw-bar">
  <?php if (isset($sgIpSearch)) { $sgIpSearch(); } ?>
  <?php if ($sgB && !$sgBHealth): ?>
  <p class="sgw-status"><i class="fas fa-circle-check" aria-hidden="true"></i><span>Tout fonctionne : pare-feu, Fail2ban<?= $sgBListActive ? ' et ' . (int) $sgBListActive . ' liste' . ($sgBListActive > 1 ? 's' : '') . ' IP' : '' ?></span></p>
  <?php else: ?><p class="sgw-status is-warn"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><span><?= $sgB ? count($sgBHealth) . ' point' . (count($sgBHealth) > 1 ? 's' : '') . ' à vérifier' : 'État indisponible' ?></span></p><?php endif; ?>
  <div class="sgw-actions">
    <nav class="sgw-scope" aria-label="Période">
      <a href="<?= sg8gEscape($sgBUrl()) ?>"<?= $sgBWeek ? '' : ' aria-current="page"' ?>>24 h</a>
      <a href="<?= sg8gEscape($sgBUrl(['period' => '7d'])) ?>"<?= $sgBWeek ? ' aria-current="page"' : '' ?>>7 jours</a>
    </nav>
    <a class="sgw-icon-btn is-boxed" href="<?= sg8gEscape($sgBUrl($sgBPeriod)) ?>" title="Actualiser · relevé <?= sg8gEscape($sgBDate('H:i:s', $sgBNow)) ?>" aria-label="Actualiser, relevé de <?= sg8gEscape($sgBDate('H:i:s', $sgBNow)) ?>"><i class="fas fa-rotate" aria-hidden="true"></i></a>
  </div>
</div>

<?php if ($sgBanIp !== ''): ?>
<section class="sgw-card sgw-pad" id="sgw-ip" aria-labelledby="sgw-ip-title">
  <div class="sgw-row-between sgw-wrap">
    <h2 id="sgw-ip-title">Fiche <code><?= sg8gEscape($sgBanIp) ?></code></h2>
    <span class="sgw-chip <?= $sgBLState ?>"><span class="sgw-dot" aria-hidden="true"></span><?= $sgBLLabel ?></span>
  </div>
  <?php if ($sgBL): $abuse = sg8gAbuseUrl($sgBanIp); ?>
  <dl class="sgw-ipcard">
    <div><dt>Pare-feu HestiaCP</dt><dd><?= !empty($sgBL['chains']) ? sg8gEscape(implode(', ', array_map('strval', (array) $sgBL['chains']))) : 'Aucune chaîne' ?></dd></div>
    <div><dt>Jails Fail2ban</dt><dd><?php if (empty($sgBL['jails'])): ?>Aucune<?php else: foreach ((array) $sgBL['jails'] as $j): if (!is_array($j)) { continue; } ?><span class="sgw-tag is-bad"><?= sg8gEscape($j['jail'] ?? '') ?> · <?= sg8gEscape($sgBLeft(array_key_exists('until', $j) && $j['until'] === null ? 'permanent' : ($j['until'] ?? null))) ?></span><?php $why = $sgBSource($j['source'] ?? null); if ($why !== ''): ?><br><span class="sgw-muted sgw-small sgw-source"><?= sg8gEscape($why) ?></span><?php endif; ?> <?php endforeach; endif; ?></dd></div>
    <div><dt>Listes IP</dt><dd><?= !empty($sgBL['lists']) ? sg8gEscape(implode(', ', array_map('strval', (array) $sgBL['lists']))) : 'Dans aucune liste' ?><?php
      if ($sgBLListState === 'blocked'): ?><br><span class="sgw-muted sgw-small">Accès web coupé par <?= sg8gEscape(implode(', ', array_map('strval', (array) ($sgBLList['by'] ?? [])))) ?></span><?php
      elseif ($sgBLListState === 'unknown'): ?><br><span class="sgw-muted sgw-small">Blocage non vérifié : iptables illisible</span><?php
      else: foreach ((array) ($sgBLList['reasons'] ?? []) as $name => $why): ?><br><span class="sgw-muted sgw-small"><?= sg8gEscape($name) ?> : <?= sg8gEscape($why) ?></span><?php endforeach; endif; ?></dd></div>
    <div><dt>Bans sur 7 jours</dt><dd><?= $sgBNum((int) ($sgBL['bans_7d'] ?? 0)) ?></dd></div>
    <div><dt>Détections Fail2ban</dt><dd><?php if (!$sgBLDetect): ?>Aucune en cours<?php else: foreach ($sgBLDetect as $d): $max = is_int($d['maxretry'] ?? null) ? $d['maxretry'] : null; ?><span class="sgw-tag <?= !empty($d['ignored']) ? '' : 'is-warn' ?>" title="Fenêtre <?= sg8gEscape($sgBDur($d['findtime'] ?? null)) ?> · première <?= sg8gEscape($sgBTime($d['first'] ?? null)) ?> · dernière <?= sg8gEscape($sgBTime($d['last'] ?? null)) ?>"><?= sg8gEscape($d['jail'] ?? '') ?> · <?= (int) $d['count'] ?><?= $max !== null ? '/' . (int) $max : '' ?> en <?= sg8gEscape($sgBDur($d['findtime'] ?? null)) ?><?= !empty($d['ignored']) ? ' · exemptée' : '' ?></span> <?php endforeach; endif; ?>
      <br><span class="sgw-muted sgw-small"><?= $sgBNum((int) ($sgBL['found_7d'] ?? 0)) ?> sur 7 jours<?php if ($sgBLDetect): ?> · dernière <?= sg8gEscape($sgBDate('H:i:s', max(array_map(static fn($d) => (int) ($d['last'] ?? 0), $sgBLDetect)))) ?><?php endif; ?><?= empty($sgBL['thresholds']) ? ' · seuils inconnus' : '' ?></span></dd></div>
    <?php if ($sgBLExempt): ?><div><dt>Exemption</dt><dd><span class="sgw-tag">ignoreip</span> <?= !empty($sgBL['exempt_all']) ? 'toutes les jails' : sg8gEscape(implode(', ', $sgBLExempt)) ?><br><span class="sgw-muted sgw-small">Jamais bannie par <?= !empty($sgBL['exempt_all']) ? 'Fail2ban' : 'ces jails' ?></span></dd></div><?php endif; ?>
    <div><dt>Blocages SmallGuard</dt><dd><?= count((array) ($sgBL['smallguard'] ?? [])) ?><?= count((array) ($sgBL['smallguard'] ?? [])) >= 20 ? '+' : '' ?> · <a href="<?= sg8gEscape($base . '?' . http_build_query($siteParams + ['tab' => 'activity', 'scope' => 'all', 'ip' => $sgBanIp])) ?>">voir dans Activité</a></dd></div>
    <div><dt>Réseau</dt><dd><code><?= sg8gEscape($sgBL['network'] ?? '') ?></code><?php if ($abuse !== ''): ?> · <a href="<?= sg8gEscape($abuse) ?>" target="_blank" rel="noopener noreferrer">AbuseIPDB <i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></a><?php endif; ?></dd></div>
  </dl>
  <?php if ($sgBLBanned): ?>
  <form method="post" action="<?= sg8gEscape($sgBUrl($sgBPeriod + ['ip' => $sgBanIp]) . '#sgw-ip') ?>" class="sgw-purge">
    <input type="hidden" name="token" value="<?= sg8gEscape($_SESSION['token'] ?? '') ?>">
    <input type="hidden" name="action" value="unban">
    <input type="hidden" name="ip" value="<?= sg8gEscape($sgBanIp) ?>">
    <label><input type="checkbox" name="confirm" value="oui" required> Débannir partout (Fail2ban et pare-feu HestiaCP)</label>
    <button class="sgw-btn is-danger" type="submit"><i class="fas fa-unlock" aria-hidden="true"></i>Débannir</button>
  </form>
  <p class="sgw-muted sgw-small">Les listes IP ne sont pas modifiées : elles sont reconstruites depuis leur source. Une IP qui recommence est bannie à nouveau.</p>
  <?php endif; ?>
  <?php endif; ?>
</section>
<?php endif; ?>

<?php foreach ($sgBHealth as $h): $bad = ($h['level'] ?? '') === 'bad'; ?>
  <div class="sgw-alert <?= $bad ? 'is-bad' : 'is-warn' ?>" role="status"><i class="fas <?= $bad ? 'fa-circle-exclamation' : 'fa-triangle-exclamation' ?>" aria-hidden="true"></i><div><?= sg8gEscape($h['text'] ?? '') ?></div></div>
<?php endforeach; ?>

<?php // Chaque carte ouvre le bloc de détail correspondant.
require_once __DIR__ . '/kpis.php';
sg8gKpis([
    ['tone' => 'bad', 'icon' => 'fa-ban', 'value' => $sgBNum($sgBTotalNow), 'label' => 'IP bannies maintenant', 'note' => 'Fail2ban et pare-feu', 'fold' => $sgBCurrent ? 'bans' : ''],
    ['tone' => 'warn', 'icon' => 'fa-eye', 'value' => !empty($sgBH['thresholds']) ? $sgBNum((int) ($sgBH['near_total'] ?? count($sgBNear))) : '—', 'label' => 'proches du ban', 'note' => '2 détections ou moins du seuil', 'fold' => 'near'],
    ['tone' => 'info', 'icon' => 'fa-clock-rotate-left', 'value' => $sgBNum((int) ($sgBH['bans'] ?? 0)), 'label' => 'bans sur ' . $sgBLabel, 'note' => $sgBNum((int) ($sgBH['unique_ips'] ?? 0)) . ' IP distinctes', 'fold' => 'history'],
    ['tone' => 'ok', 'icon' => 'fa-shield-halved', 'value' => !empty($sgBNet['available']) ? $sgBNum($sgBPkt('ipset')) : '—', 'label' => 'paquets bloqués par les listes',
     'note' => $sgBNum($sgBListEntries) . "\u{A0}entrées · " . count($sgBLists) . "\u{A0}liste" . (count($sgBLists) > 1 ? 's' : ''), 'fold' => 'firewall'],
]); ?>

<div class="sgw-split is-stretch">
  <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-now-title">
    <h2 id="sgw-now-title">Bannies maintenant</h2><p class="sgw-muted">Dernières IP bannies · temps restant avant la fin du ban</p>
    <?php if (!$sgBCurrent): ?><p class="sgw-empty">Aucune IP bannie en ce moment.</p><?php else: ?>
    <ul class="sgw-banlist">
      <?php foreach (array_slice($sgBCurrent, 0, 5) as $row): $by = (array) ($row['jails'] ?? []) ?: (array) ($row['chains'] ?? []);
          $until = $row['until'] ?? null; $since = (int) ($row['since'] ?? 0);
          // Part de la durée du ban encore à courir.
          $share = $until === 'permanent' ? 100 : (is_int($until) && $until > $since && $since > 0 ? max(2, min(100, (int) round(($until - $sgBNow) / ($until - $since) * 100))) : null); ?>
        <li><a href="<?= sg8gEscape($sgBIpUrl((string) $row['ip'])) ?>" title="<?= is_int($until) ? 'Fin du ban : ' . sg8gEscape($sgBTime($until)) . ' · ' : '' ?>voir la fiche">
          <span class="sgw-row-between"><span class="sgw-ban-who"><code><?= sg8gEscape($row['ip']) ?></code><span class="sgw-tag is-bad"><?= sg8gEscape((string) (reset($by) ?: 'pare-feu')) ?><?= count($by) > 1 ? ' +' . (count($by) - 1) : '' ?></span></span><small><?= sg8gEscape($sgBStill($until)) ?></small></span>
          <?php if ($share !== null): ?><span class="sgw-meter is-left" aria-hidden="true"><span style="width:<?= $share ?>%"></span></span><?php endif; ?>
        </a></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </section>
  <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-toplists-title">
    <h2 id="sgw-toplists-title">Listes qui bloquent le plus</h2><p class="sgw-muted">Paquets rejetés depuis le chargement du pare-feu</p>
    <?php if (!$sgBTopLists): ?><p class="sgw-empty">Aucun paquet bloqué par une liste.</p><?php else: ?>
    <ol class="sgw-top is-ranked">
      <?php foreach ($sgBTopLists as $l): $hits = (int) $l['packets']; ?>
        <li><div class="sgw-top-row">
          <span class="sgw-row-between"><span><?= sg8gEscape($l['name'] ?? '') ?></span><strong><?= $sgBNum($hits) ?></strong></span>
          <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round($hits / max(1, $sgBListHits) * 100) ?>%"></span></span>
        </div></li>
      <?php endforeach; ?>
    </ol>
    <?php endif; ?>
  </section>
</div>

<?php if ($sgBCurrent): ?>
<details class="sgw-fold" id="sgw-fold-bans" data-sgw-fold="bans">
<summary><h2>Toutes les IP bannies</h2><small><?= $sgBNum($sgBTotalNow) ?> IP</small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
<section class="sgw-card sgw-table-card" aria-labelledby="sgw-current-title">
  <div class="sgw-pad sgw-row-between sgw-wrap">
    <div><h2 id="sgw-current-title">Bans en cours</h2><p class="sgw-muted"><?= $sgBNum((int) ($sgB['current_total'] ?? 0)) ?> IP<?= (int) ($sgB['current_total'] ?? 0) > count($sgBCurrent) ? ' · ' . count($sgBCurrent) . ' plus récentes affichées' : '' ?></p></div>
    <label class="sgw-search"><i class="fas fa-filter" aria-hidden="true"></i><span class="sgw-sr">Filtrer les IP bannies</span>
      <input type="search" class="form-control" maxlength="45" placeholder="Filtrer le tableau" data-sgw-table-filter="sgw-current-rows"></label>
  </div>
  <?php if (!$sgBCurrent): ?><p class="sgw-empty">Aucune IP bannie en ce moment.</p><?php else: ?>
  <div class="sgw-table-box sgw-scroll">
    <table class="sgw-table" data-sgw-sortable>
      <thead><tr><th>IP</th><th>Bannie par</th><th>Source</th><th aria-sort="descending">Depuis</th><th>Temps restant</th><th>Récidive</th><th data-sgw-nosort><span class="sgw-sr">Fiche</span></th></tr></thead>
      <tbody id="sgw-current-rows">
      <?php foreach ($sgBCurrent as $row): $ip = (string) $row['ip']; ?>
        <tr>
          <td><code class="sgw-mono"><?= sg8gEscape($ip) ?></code></td>
          <td><?php foreach ((array) ($row['jails'] ?? []) as $j): ?><span class="sgw-tag is-bad"><?= sg8gEscape($j) ?></span> <?php endforeach; if (empty($row['jails'])): foreach ((array) ($row['chains'] ?? []) as $c): ?><span class="sgw-tag" title="Chaîne du pare-feu HestiaCP"><?= sg8gEscape($c) ?></span> <?php endforeach; endif; ?></td>
          <td class="sgw-source"><?= sg8gEscape($sgBSource($row['source'] ?? null, (string) ($row['area'] ?? '')) ?: '—') ?></td>
          <td class="sgw-nowrap" data-sort="<?= (int) ($row['since'] ?? 0) ?>"><?= sg8gEscape($sgBTime($row['since'] ?? null)) ?></td>
          <td data-sort="<?= ($row['until'] ?? null) === 'permanent' ? PHP_INT_MAX : (int) ($row['until'] ?? 0) ?>"><?= sg8gEscape($sgBLeft($row['until'] ?? null)) ?></td>
          <td data-sort="<?= (int) ($row['count'] ?? 1) ?>"><?= (int) ($row['count'] ?? 1) > 1 ? '×' . (int) $row['count'] : '—' ?></td>
          <td class="is-num"><a class="sgw-icon-btn" href="<?= sg8gEscape($sgBIpUrl($ip)) ?>" title="Fiche de <?= sg8gEscape($ip) ?>" aria-label="Fiche de <?= sg8gEscape($ip) ?>"><i class="fas fa-magnifying-glass" aria-hidden="true"></i></a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</section>
</details>

<?php endif; ?>
<details class="sgw-fold" id="sgw-fold-near" data-sgw-fold="near">
<summary><h2>Proches du ban et récidivistes</h2><small><?= count($sgBNear) ?> IP proche<?= count($sgBNear) > 1 ? 's' : '' ?> du seuil</small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
<section class="sgw-card sgw-table-card" aria-labelledby="sgw-near-title">
  <div class="sgw-pad"><h2 id="sgw-near-title">Proches du ban</h2><p class="sgw-muted">IP à deux détections ou moins du seuil (maxretry) dans la fenêtre de leur jail (findtime) · hors IP exemptées et déjà bannies</p></div>
  <?php if (empty($sgBH['thresholds'])): ?><p class="sgw-empty">Seuils Fail2ban illisibles : liste indisponible.</p>
  <?php elseif (!$sgBNear): ?><p class="sgw-empty">Aucune IP proche du seuil en ce moment.</p><?php else: ?>
  <div class="sgw-table-box sgw-scroll">
    <table class="sgw-table" data-sgw-sortable>
      <thead><tr><th>IP</th><th>Jail</th><th aria-sort="descending">Détections</th><th class="is-num">Avant ban</th><th>Fenêtre</th><th>Dernière</th><th data-sgw-nosort><span class="sgw-sr">Fiche</span></th></tr></thead>
      <tbody>
      <?php foreach ($sgBNear as $d): $ip = (string) $d['ip']; $count = (int) ($d['count'] ?? 0); $max = max(1, (int) ($d['maxretry'] ?? 1)); $left = max(0, $max - $count); ?>
        <tr>
          <td><code class="sgw-mono"><?= sg8gEscape($ip) ?></code></td>
          <td><code><?= sg8gEscape($d['jail'] ?? '') ?></code></td>
          <td class="sgw-cell-meter" data-sort="<?= round($count / $max, 4) ?>"><span><?= $count ?>/<?= $max ?></span><span class="sgw-meter is-near" aria-hidden="true"><span style="width:<?= min(100, (int) round($count / $max * 100)) ?>%"></span></span></td>
          <td class="is-num" data-sort="<?= $left ?>"><?= $left === 0 ? '<span class="sgw-tag is-bad">imminent</span>' : $left ?></td>
          <td data-sort="<?= (int) ($d['findtime'] ?? 0) ?>"><?= sg8gEscape($sgBDur($d['findtime'] ?? null)) ?></td>
          <td data-sort="<?= (int) ($d['last'] ?? 0) ?>"><?= sg8gEscape(is_int($d['last'] ?? null) ? $sgBDate('H:i:s', $d['last']) : '—') ?></td>
          <td class="is-num"><a class="sgw-icon-btn" href="<?= sg8gEscape($sgBIpUrl($ip)) ?>" title="Fiche de <?= sg8gEscape($ip) ?>" aria-label="Fiche de <?= sg8gEscape($ip) ?>"><i class="fas fa-magnifying-glass" aria-hidden="true"></i></a></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php if ((int) ($sgBH['near_total'] ?? 0) > count($sgBNear)): ?><p class="sgw-muted sgw-small sgw-pad"><?= count($sgBNear) ?> premières sur <?= (int) $sgBH['near_total'] ?></p><?php endif; ?>
  <?php endif; ?>
</section>

  <div class="sgw-card sgw-pad">
    <h2>IP récidivistes</h2>
    <p class="sgw-muted">Les plus bannies sur <?= $sgBLabel ?></p>
    <?php $tops = array_values(array_filter((array) ($sgBH['top_ips'] ?? []), static fn($t) => is_array($t) && $sgBIp($t['ip'] ?? null)));
          $topMaxB = max(1, ...array_map(static fn($t) => (int) ($t['bans'] ?? 0), $tops ?: [[]])); ?>
    <?php if (!$tops): ?><p class="sgw-empty">Aucune.</p><?php endif; ?>
    <ol class="sgw-top is-ranked">
      <?php foreach ($tops as $t): ?>
        <li><a href="<?= sg8gEscape($sgBIpUrl((string) $t['ip'])) ?>">
          <span class="sgw-row-between"><span><code><?= sg8gEscape($t['ip']) ?></code> <small><?= sg8gEscape(implode(', ', array_map('strval', (array) ($t['jails'] ?? [])))) ?></small></span><strong><?= $sgBNum((int) ($t['bans'] ?? 0)) ?></strong></span>
          <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round((int) ($t['bans'] ?? 0) / $topMaxB * 100) ?>%"></span></span>
        </a></li>
      <?php endforeach; ?>
    </ol>
    <?php $nets = array_values(array_filter((array) ($sgBH['top_networks'] ?? []), 'is_array')); if ($nets): ?>
    <h3 class="sgw-subhead">Réseaux récurrents</h3>
    <p class="sgw-muted sgw-small">Plusieurs IP bannies dans la même plage (/24 en IPv4, /64 en IPv6). Pour bloquer une plage entière : liste IP dans Serveur › Pare-feu.</p>
    <ul class="sgw-netlist">
      <?php foreach ($nets as $n): ?><li><code><?= sg8gEscape($n['network'] ?? '') ?></code><span><?= $sgBNum((int) ($n['ips'] ?? 0)) ?> IP · <?= $sgBNum((int) ($n['bans'] ?? 0)) ?> bans</span></li><?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </div>
</details>

<details class="sgw-fold" id="sgw-fold-history" data-sgw-fold="history">
<summary><h2>Historique Fail2ban</h2><small><?= $sgBNum((int) ($sgBH['bans'] ?? 0)) ?> bans sur <?= $sgBLabel ?></small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
<div class="sgw-split is-stretch">
  <div class="sgw-card sgw-pad sgw-grow-2">
    <div class="sgw-row-between sgw-wrap">
      <div><h2>Bans Fail2ban par <?= $sgBWeek ? 'jour' : 'heure' ?></h2><p class="sgw-muted">Toutes jails · <?= $sgBWeek ? '7 derniers jours' : 'dernières 24 h' ?></p></div>
      <div class="sgw-figures">
        <div><strong><?= $sgBNum((int) ($sgBH['bans'] ?? 0)) ?></strong><small>bans</small></div>
        <div><strong><?= $sgBNum((int) ($sgBH['unique_ips'] ?? 0)) ?></strong><small>IP distinctes</small></div>
        <div><strong><?= count($sgBJails) ?></strong><small>jails actives</small></div>
      </div>
    </div>
    <div class="sgw-histogram" role="img" aria-label="Bans par <?= $sgBWeek ? 'jour' : 'heure' ?> : <?= (int) ($sgBH['bans'] ?? 0) ?> au total">
      <?php foreach ($sgBBuckets as $i => $v):
          $when = $sgBWeek ? $sgBDate('d/m', $sgBNow - (count($sgBBuckets) - 1 - $i) * 86400) : $sgBDate('H', $sgBNow - (count($sgBBuckets) - 1 - $i) * 3600) . ' h'; ?>
        <span style="height:<?= max(2, (int) round($v / $sgBMax * 100)) ?>%"<?= $v === $sgBMax && $v > 0 ? ' class="is-peak"' : '' ?> title="<?= sg8gEscape($when) ?> : <?= $v ?> ban(s)"></span>
      <?php endforeach; ?>
    </div>
    <div class="sgw-axis" aria-hidden="true"><?= $sgBWeek ? '<span>il y a 7 j</span><span>il y a 3 j</span><span>aujourd’hui</span>' : '<span>il y a 24 h</span><span>il y a 12 h</span><span>maintenant</span>' ?></div>
  </div>
  <div class="sgw-card sgw-pad sgw-grow-1">
    <h2>Jails</h2>
    <p class="sgw-muted">Bans sur <?= $sgBLabel ?> · bannies en ce moment</p>
    <?php if (!$sgBJails): ?><p class="sgw-empty">Aucun ban sur la période.</p><?php endif; ?>
    <ol class="sgw-top is-ranked">
      <?php foreach ($sgBJails as $j): $name = (string) ($j['jail'] ?? ''); ?>
        <li><div class="sgw-top-row">
          <span class="sgw-row-between"><span><code><?= sg8gEscape($name) ?></code><?php if (!empty($sgBJailNow[$name])): ?> <small><?= (int) $sgBJailNow[$name] ?> en cours</small><?php endif; ?></span><strong><?= $sgBNum((int) ($j['bans'] ?? 0)) ?></strong></span>
          <span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round((int) ($j['bans'] ?? 0) / $sgBJailMax * 100) ?>%"></span></span>
        </div></li>
      <?php endforeach; ?>
    </ol>
    <?php if (!empty($sgB['idle_jails'])): ?><p class="sgw-muted sgw-small">Sans ban sur la période : <?= sg8gEscape(implode(', ', array_map('strval', (array) $sgB['idle_jails']))) ?></p><?php endif; ?>
  </div>
</div>

  <section class="sgw-card sgw-table-card" aria-labelledby="sgw-recent-title">
    <div class="sgw-pad"><h2 id="sgw-recent-title">Derniers événements Fail2ban</h2><p class="sgw-muted">Bans et levées de ban · 60 au plus</p></div>
    <?php $recent = array_values(array_filter((array) ($sgBH['recent'] ?? []), static fn($e) => is_array($e) && $sgBIp($e['ip'] ?? null))); ?>
    <?php if (!$recent): ?><p class="sgw-empty">Aucun événement sur la période.</p><?php else: ?>
    <div class="sgw-table-box sgw-scroll">
      <table class="sgw-table" data-sgw-sortable>
        <thead><tr><th aria-sort="descending">Heure</th><th>Événement</th><th>Jail</th><th>IP</th></tr></thead>
        <tbody>
        <?php foreach ($recent as $e): $ban = ($e['action'] ?? '') === 'Ban'; ?>
          <tr><td data-sort="<?= (int) ($e['time'] ?? 0) ?>"><?= sg8gEscape($sgBTime($e['time'] ?? null)) ?></td>
            <td><span class="sgw-tag<?= $ban ? ' is-bad' : '' ?>"><?= $ban ? 'Ban' : 'Levée' ?></span></td>
            <td><code><?= sg8gEscape($e['jail'] ?? '') ?></code></td>
            <td><a href="<?= sg8gEscape($sgBIpUrl((string) $e['ip'])) ?>"><code><?= sg8gEscape($e['ip']) ?></code></a></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
    <?php endif; ?>
  </section>
</details>

<details class="sgw-fold" id="sgw-fold-firewall" data-sgw-fold="firewall">
<summary><h2>Détails du pare-feu</h2><small>origine, règles, <?= count($sgBLists) ?> liste<?= count($sgBLists) > 1 ? 's' : '' ?>, chaînes</small><i class="fas fa-chevron-down" aria-hidden="true"></i></summary>
<?php if (!empty($sgBNet['available'])): $sgBTop = array_values(array_filter((array) ($sgBNet['top'] ?? []), 'is_array')); ?>
<div class="sgw-split is-stretch">
  <section class="sgw-card sgw-pad sgw-grow-1" aria-labelledby="sgw-net-title">
    <h2 id="sgw-net-title">Paquets rejetés par origine</h2>
    <p class="sgw-muted">iptables et ip6tables · compteurs remis à zéro au rechargement du pare-feu · total <strong><?= $sgBNum($sgBNetTotal) ?></strong> (<?= sg8gEscape($sgBBytes($sgBNet['total']['bytes'] ?? null)) ?>)</p>
    <div class="sgw-share" role="img" aria-label="Répartition des <?= $sgBNetTotal ?> paquets rejetés">
      <?php foreach ($sgBKindMeta as $kind => [$label]): $v = $sgBPkt($kind); if ($v <= 0) { continue; } ?>
        <span class="is-<?= $kind ?>" style="flex-grow:<?= $v ?>" title="<?= sg8gEscape($label) ?> : <?= $sgBNum($v) ?> paquets"></span>
      <?php endforeach; ?>
      <?php if ($sgBNetTotal === 0): ?><span class="is-empty" style="flex-grow:1"></span><?php endif; ?>
    </div>
    <ul class="sgw-legend">
      <?php foreach ($sgBKindMeta as $kind => [$label, $hint]): $v = $sgBPkt($kind); ?>
        <li title="<?= sg8gEscape($hint) ?>"><span class="sgw-swatch is-<?= $kind ?>" aria-hidden="true"></span><span><?= sg8gEscape($label) ?></span>
          <strong><?= $sgBNum($v) ?></strong><small><?= $sgBNetTotal > 0 ? number_format($v / $sgBNetTotal * 100, 1, ',', '') . ' %' : '—' ?> · <?= sg8gEscape($sgBBytes($sgBNet[$kind]['bytes'] ?? null)) ?></small></li>
      <?php endforeach; ?>
    </ul>
  </section>
  <section class="sgw-card sgw-table-card sgw-grow-2" aria-labelledby="sgw-rules-title">
    <div class="sgw-pad"><h2 id="sgw-rules-title">Règles qui rejettent le plus</h2><p class="sgw-muted">Hors IP bannies une à une (chaînes Fail2ban ci-dessous)</p></div>
    <?php if (!$sgBTop): ?><p class="sgw-empty">Aucun paquet rejeté.</p><?php else: ?>
    <div class="sgw-table-box">
      <table class="sgw-table sgw-compact" data-sgw-sortable>
        <thead><tr><th>Origine</th><th>Chaîne</th><th>Source</th><th>Détail</th><th class="is-num" aria-sort="descending">Paquets</th><th class="is-num">Volume</th></tr></thead>
        <tbody>
        <?php foreach ($sgBTop as $r): $kind = in_array($r['kind'] ?? '', ['policy', 'rules', 'ipset'], true) ? $r['kind'] : 'rules'; ?>
          <tr><td class="is-nowrap"><span class="sgw-swatch is-<?= $kind ?>" aria-hidden="true"></span><?= sg8gEscape($sgBKindMeta[$kind][0]) ?></td>
            <td class="is-nowrap"><code><?= sg8gEscape(($r['chain'] ?? '') . (($r['family'] ?? '') === 'v6' ? ' · v6' : '')) ?></code></td>
            <td><code><?= sg8gEscape(($r['source'] ?? '') ?: '—') ?></code></td>
            <td class="sgw-muted"><?= sg8gEscape(trim(($r['target'] ?? '') . ' ' . ($r['detail'] ?? ''))) ?></td>
            <td class="is-num" data-sort="<?= (int) ($r['packets'] ?? 0) ?>"><?= $sgBNum((int) ($r['packets'] ?? 0)) ?></td>
            <td class="is-num" data-sort="<?= (int) ($r['bytes'] ?? 0) ?>"><?= sg8gEscape($sgBBytes((int) ($r['bytes'] ?? 0))) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
    <?php endif; ?>
  </section>
</div>
<?php endif; ?>

<div class="sgw-split is-stretch">
  <section class="sgw-card sgw-table-card sgw-grow-2" aria-labelledby="sgw-lists-title">
    <div class="sgw-pad"><h2 id="sgw-lists-title">Listes IP (ipset)</h2><p class="sgw-muted">Serveur › Pare-feu, plus les listes du noyau hors HestiaCP · triées par paquets rejetés depuis le dernier chargement du pare-feu</p></div>
    <?php if (!$sgBLists): ?><p class="sgw-empty">Aucune liste IP.</p><?php else: ?>
    <div class="sgw-table-box">
      <table class="sgw-table" data-sgw-sortable>
        <thead><tr><th>Liste</th><th>Entrées</th><th>Règle</th><th aria-sort="descending">Paquets rejetés</th><th>Mise à jour</th></tr></thead>
        <tbody>
        <?php foreach ($sgBLists as $l):
            $rules = array_values(array_filter((array) ($l['rules'] ?? []), 'is_array'));
            $entries = is_int($l['entries'] ?? null) ? $l['entries'] : null;
            $hits = is_int($l['packets'] ?? null) ? $l['packets'] : null; ?>
          <tr>
            <td data-sort="<?= sg8gEscape($l['name'] ?? '') ?>"><strong><?= sg8gEscape($l['name'] ?? '') ?></strong><?php if ($hits !== null && $hits > 0 && $hits === $sgBListHits): ?> <span class="sgw-tag is-bad" title="Liste qui rejette le plus de paquets"><i class="fas fa-trophy" aria-hidden="true"></i> bloque le plus</span><?php endif; ?><br><small class="sgw-muted"><?= sg8gEscape($sgBKinds[$l['kind'] ?? ''] ?? 'Source') ?> · IP<?= sg8gEscape($l['version'] ?? 'v4') ?><?= !empty($l['suspended']) ? ' · suspendue' : '' ?></small></td>
            <td class="sgw-cell-meter" data-sort="<?= (int) $entries ?>"><?php if ($entries === null): ?><span class="sgw-tag is-warn">non chargée</span><?php else: ?><span><?= $sgBNum($entries) ?></span><span class="sgw-meter" aria-hidden="true"><span style="width:<?= (int) round($entries / $sgBListMax * 100) ?>%"></span></span><?php endif; ?></td>
            <td><?php if (!$rules && $hits !== null && empty($l['declared'])): ?><span class="sgw-tag is-bad">règle hors HestiaCP</span><?php elseif (!$rules): ?><span class="sgw-muted">aucune</span><?php else: foreach ($rules as $r): ?><span class="sgw-tag<?= ($r['action'] ?? '') === 'DROP' ? ' is-bad' : '' ?>"><?= sg8gEscape(($r['action'] ?? '') . ' ' . ($r['protocol'] ?? '') . ' ' . (in_array($r['port'] ?? '', ['', '0'], true) ? 'tous ports' : ($r['port'] ?? ''))) ?><?= !empty($r['suspended']) ? ' (suspendue)' : '' ?></span> <?php endforeach; endif; ?></td>
            <td class="sgw-cell-meter" data-sort="<?= (int) $hits ?>"<?= $hits !== null ? ' title="' . sg8gEscape($sgBBytes($l['bytes'] ?? null)) . '"' : '' ?>><span><?= $sgBNum($hits) ?></span><?php if ($hits !== null): ?><span class="sgw-meter is-hits" aria-hidden="true"><span style="width:<?= (int) round($hits / max(1, $sgBListHits) * 100) ?>%"></span></span><?php endif; ?></td>
            <td data-sort="<?= sg8gEscape(($l['date'] ?? '') . ' ' . ($l['time'] ?? '')) ?>"><?= ($l['date'] ?? '') !== '' ? sg8gEscape($l['date']) : '<span class="sgw-muted">—</span>' ?><?= !empty($l['autoupdate']) ? ' <span class="sgw-tag is-ok">auto</span>' : '' ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
        <tfoot>
          <tr>
            <td><strong>Total</strong> · <?= count($sgBLists) ?> liste<?= count($sgBLists) > 1 ? 's' : '' ?><?= $sgBListLoaded < count($sgBLists) ? ' <small class="sgw-muted">(' . (count($sgBLists) - $sgBListLoaded) . ' non chargée' . (count($sgBLists) - $sgBListLoaded > 1 ? 's' : '') . ')</small>' : '' ?></td>
            <td><strong><?= $sgBNum($sgBListEntries) ?></strong></td>
            <td></td>
            <td title="<?= sg8gEscape($sgBBytes($sgBListBytes)) ?>"><strong><?= !empty($sgBNet['available']) ? $sgBNum($sgBListPackets) : '—' ?></strong> <small class="sgw-muted"><?= sg8gEscape($sgBBytes($sgBListBytes)) ?></small></td>
            <td></td>
          </tr>
        </tfoot>
      </table>
    </div>
    <?php endif; ?>
  </section>
  <div class="sgw-card sgw-pad sgw-grow-1">
    <h2>Chaînes du pare-feu</h2>
    <p class="sgw-muted">Chaînes <code>fail2ban-*</code> de HestiaCP : IP bloquées et paquets rejetés</p>
    <?php if (!$sgBChains): ?><p class="sgw-empty">Aucune chaîne Fail2ban chargée.</p><?php else: ?>
    <ul class="sgw-netlist">
      <?php foreach ($sgBChains as $c): ?><li><code><?= sg8gEscape($c['chain'] ?? '') ?></code><span><?= $sgBNum((int) ($c['rules'] ?? 0)) ?> IP · <?= $sgBNum((int) ($c['packets'] ?? 0)) ?> paquets</span></li><?php endforeach; ?>
      <li class="is-total"><strong>Total</strong><span><?= $sgBNum(array_sum(array_map(static fn($c) => (int) ($c['rules'] ?? 0), $sgBChains))) ?> IP · <?= $sgBNum(array_sum(array_map(static fn($c) => (int) ($c['packets'] ?? 0), $sgBChains))) ?> paquets</span></li>
    </ul>
    <?php endif; ?>
  </div>
</div>

<?php if ($sgBGuard): ?><p class="sgw-muted sgw-small">SmallGuard, au niveau HTTP : <a href="<?= sg8gEscape($activityAllUrl) ?>"><?= $sgBNum((int) ($sgBGuard['total'] ?? 0)) ?><?= !empty($sgBGuard['capped']) ? '+' : '' ?> requêtes refusées</a> sur <?= $sgBLabel ?>, <?= $sgBNum((int) ($sgBGuard['unique_ips'] ?? 0)) ?> IP.</p><?php endif; ?>
<p class="sgw-muted sgw-small sgw-foot">Sources : <code>banlist.conf</code> et <code>ipset.conf</code> de HestiaCP, base et journal Fail2ban (<code>fail2ban.log</code> et sa rotation), compteurs <code>iptables</code>, journal SmallGuard. Lecture seule ; seul « Débannir » modifie le pare-feu. En ligne de commande : <code>v-smallguard8g bans --hours 168</code>, <code>lookup IP</code>, <code>unban IP</code> (JSON).</p>
</details>

