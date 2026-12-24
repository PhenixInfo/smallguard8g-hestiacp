<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/** Chiffres clés : un seul composant pour tous les onglets, juste sous le menu. */
// Fonction d'affichage seule, sans donnée : refusée hors du panneau (index.php définit sg8gEscape).
if (!function_exists('sg8gEscape')) {
    http_response_code(403);
    exit;
}

/**
 * Affiche une rangée de cartes centrées.
 * Clés : tone (ok, info, warn, bad), icon, value, label, note ; href et title si la carte mène au détail ; fold = bloc replié à ouvrir ; long = petit corps.
 * Les textes sont échappés ici : l'appelant passe des valeurs brutes.
 */
function sg8gKpis(array $cards): void
{ ?>
<section class="sgw-kpis" aria-label="Chiffres clés">
  <?php foreach (array_filter($cards) as $card):
      $value = (string) $card['value'];
      $fold = (string) ($card['fold'] ?? '');
      $href = $fold !== '' ? '#sgw-fold-' . $fold : (string) ($card['href'] ?? '');
      $tag = $href !== '' ? 'a' : 'div'; ?>
  <<?= $tag ?> class="sgw-card sgw-kpi"<?php if ($href !== ''): ?> href="<?= sg8gEscape($href) ?>"<?= $fold !== '' ? ' data-sgw-open-fold="' . sg8gEscape($fold) . '"' : '' ?> title="<?= sg8gEscape($card['title'] ?? 'Voir le détail') ?>"<?php endif; ?>>
    <span class="sgw-kpi-icon is-<?= sg8gEscape($card['tone']) ?>"><i class="fas <?= sg8gEscape($card['icon']) ?>" aria-hidden="true"></i></span>
    <span class="sgw-stat-value<?= mb_strlen($value) > 9 || !empty($card['long']) ? ' is-long' : '' ?>"><?= sg8gEscape($value) ?></span>
    <span class="sgw-stat-label"><?= sg8gEscape($card['label']) ?></span>
    <?php if (($card['note'] ?? '') !== ''): ?><span class="sgw-stat-note"><?= sg8gEscape($card['note']) ?></span><?php endif; ?>

  </<?= $tag ?>>
  <?php endforeach; ?>
</section>
<?php }
