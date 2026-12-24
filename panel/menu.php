<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/** Ajoute SmallGuard au menu Plugins en réutilisant la session HestiaCP. */
$sg8gAdmin = ($_SESSION['userContext'] ?? '') === 'admin'
    && ($_SESSION['look'] ?? '') === ''
    && is_string($_SESSION['user'] ?? null)
    && is_string($_SESSION['ROOT_USER'] ?? null)
    && hash_equals($_SESSION['ROOT_USER'], $_SESSION['user']);
if ($sg8gAdmin):
    $sg8gVersion = trim((string) file_get_contents('/usr/local/lib/smallguard8g/VERSION'));
    if (!preg_match('/^0\.[0-9]+\.[0-9]+$/D', $sg8gVersion)) {
        $sg8gVersion = '0';
    }
?>
<script defer src="/plugins/smallguard8g/menu.js?v=<?= rawurlencode($sg8gVersion) ?>"></script>
<?php
    // États SmallGuard des domaines du compte, seulement pour Web > liste et édition :
    // un appel au pont limité à ce compte, jamais sur les autres pages de HestiaCP.
    $sg8gPath = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
    if (in_array($sg8gPath, ['/list/web/', '/edit/web/'], true) && defined('HESTIA_CMD')
        && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/D', $_SESSION['user'])) {
        $sg8gOut = [];
        $sg8gCode = 1;
        exec(HESTIA_CMD . 'v-smallguard8g domains --user ' . escapeshellarg($_SESSION['user']) . ' 2>/dev/null', $sg8gOut, $sg8gCode);
        $sg8gStates = [];
        $sg8gList = $sg8gCode === 0 ? json_decode(implode("\n", $sg8gOut), true) : null;
        foreach (is_array($sg8gList) ? $sg8gList : [] as $sg8gItem) {
            if (!is_array($sg8gItem) || !is_string($sg8gItem['domain'] ?? null)) { continue; }
            $sg8gStates[$sg8gItem['domain']] = !empty($sg8gItem['needs_reapply']) ? 'pending' : (!empty($sg8gItem['active']) ? 'ok' : 'off');
        }
?>
<script type="application/json" id="sg8g-states"><?= json_encode($sg8gStates, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
<?php
    }
endif; ?>
