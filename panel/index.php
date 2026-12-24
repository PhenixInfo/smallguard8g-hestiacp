<?php
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
/**
 * SmallGuard 8G - interface HestiaCP, reprise du WAF V0.4.1.1.
 * Administration des domaines Apache uniquement : aucun auto_prepend_file.
 */
declare(strict_types=1);

$hestia = '/usr/local/hestia';
chdir($hestia . '/web');
$TAB = 'SMALLGUARD8G';
require $hestia . '/web/inc/main.php';
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');

$sgAdmin = ($_SESSION['userContext'] ?? '') === 'admin'
    && ($_SESSION['look'] ?? '') === ''
    && ($read_only ?? false) !== true
    && is_string($_SESSION['user'] ?? null)
    && is_string($_SESSION['ROOT_USER'] ?? null)
    && hash_equals($_SESSION['ROOT_USER'], $_SESSION['user']);
if (!$sgAdmin) {
    http_response_code(403);
    exit('SmallGuard 8G : accès réservé à l’administrateur HestiaCP.');
}

function sg8gEscape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Les arguments shell sont échappés et contrôlés aussi côté commande privilégiée. */
function sg8gCommand(array $args): array
{
    $cmd = HESTIA_CMD . 'v-smallguard8g';
    foreach ($args as $arg) {
        $cmd .= ' ' . escapeshellarg((string) $arg);
    }
    $output = [];
    $result = 1;
    exec($cmd . ' 2>&1', $output, $result);
    return [$result, implode("\n", $output)];
}

function sg8gJson(array $args): array
{
    [$status, $output] = sg8gCommand($args);
    if ($status !== 0) {
        throw new RuntimeException(substr($output, 0, 450));
    }
    $value = json_decode($output, true);
    if (!is_array($value)) {
        throw new RuntimeException('Réponse SmallGuard invalide.');
    }
    return $value;
}

// Lecture de la même version que le générateur Apache et l'installateur.
$sgVersion = trim((string) file_get_contents('/usr/local/lib/smallguard8g/VERSION'));
if (!preg_match('/^0\.[0-9]+\.[0-9]+$/D', $sgVersion)) {
    throw new RuntimeException('Version SmallGuard invalide.');
}
$sgOptions = [
    'data_leak' => 'Fichiers sensibles et données exposées',
    'indexes' => 'Désactiver le listing des répertoires',
    'nosniff' => 'Ajouter X-Content-Type-Options: nosniff',
    'trace' => 'Bloquer TRACE / TRACK',
    'referrer_policy' => 'Referrer-Policy : limiter la divulgation de l’origine',
    'xframe' => 'X-Frame-Options SAMEORIGIN (facultatif)',
    'hide_powered_by' => 'Masquer X-Powered-By (version PHP)',
    'permissions_policy' => 'Permissions-Policy : caméra, micro, USB coupés',
    'host_strict' => 'Vérifier strictement le Host (domaine et alias HestiaCP)',
    'block_pma' => 'Bloquer phpMyAdmin et phpPgAdmin (alias HestiaCP compris)',
    'static_cache' => 'Cache navigateur des fichiers statiques servis par Apache',
    'ai_bots' => 'Robots IA : entraînement et collecte (Ultimate AI Block List)',
    'ai_search' => 'Robots IA : recherche et assistants',
    'empty_ua' => 'Refuser les requêtes sans User-Agent (optionnel)',
    'sg_core' => 'SmallGuard : scanners et wrappers PHP',
    'sg_injections' => 'SmallGuard : injections renforcées (paramètres décodés)',
    'honeypot' => 'Dossier piège /admin-backup/ (robots.txt à compléter)',
    'apache_decode' => 'Apache Decode : signatures 8G sur les paramètres décodés',
    'cms' => 'WordPress et PrestaShop : XML-RPC, ?author=ID, liste des comptes REST, scripts dans les uploads, installateur, version exposée, répertoires internes',
    'wp_internal_php' => 'WordPress : bloquer les accès directs aux includes (optionnel, attention Multisite)',
];
$sgGroups = [
    'QS' => 'Paramètres URL',
    'URI' => 'Chemins URL',
    'UA' => 'Agents utilisateurs',
    'RH' => 'Hôtes distants',
    'REF' => 'En-têtes Referer',
    'METHOD' => 'Méthodes HTTP',
];
// Un seul jeu de réglages pour tous les domaines : miroir de DEFAULT_OPTIONS (sg8g.py).
$sgDefaults = ['data_leak', 'indexes', 'nosniff', 'trace', 'referrer_policy', 'hide_powered_by', 'sg_core', 'sg_injections', 'cms'];
$sgRecommendedSkipped = ['8G-UA-003', '8G-RH-001', '8G-QS-019', '8G-QS-039'];
$sgError = '';
$sgSuccess = '';
$sgAll = [];
// Un seul appel privilégié pour l'inventaire, le catalogue et l'état du moteur (V0.4.32).
try {
    $sgPanel = sg8gJson(['panel']);
} catch (Throwable $e) {
    $sgPanel = ['domains' => null, 'domains_error' => $e->getMessage(), 'catalogue' => [], 'catalogue_error' => $e->getMessage()];
}
if (is_array($sgPanel['domains'] ?? null)) {
    $sgAll = $sgPanel['domains'];
} else {
    $sgError = 'Lecture des domaines impossible : ' . (string) ($sgPanel['domains_error'] ?? '');
}
/** Index « compte/domaine » des entrées valides de l'inventaire. */
function sg8gLookup(array $all): array
{
    $lookup = [];
    foreach ($all as $entry) {
        if (is_array($entry) && is_string($entry['user'] ?? null) && is_string($entry['domain'] ?? null)) {
            $lookup[$entry['user'] . '/' . $entry['domain']] = $entry;
        }
    }
    return $lookup;
}
$sgLookup = sg8gLookup($sgAll);
$sgOwner = $_GET['user'] ?? '';
$sgDomain = $_GET['domain'] ?? '';
$sgSite = $_GET['site'] ?? '';
if (!is_string($sgSite)) { http_response_code(400); exit('Domaine incorrect.'); }
if ($sgSite !== '' && isset($sgLookup[$sgSite])) {
    $sgOwner = $sgLookup[$sgSite]['user'];
    $sgDomain = $sgLookup[$sgSite]['domain'];
}
if (!is_string($sgOwner) || !is_string($sgDomain)) {
    http_response_code(400);
    exit('Sélection de domaine invalide.');
}
// Raccourci HestiaCP : ?domain= sans compte ; le compte courant d'abord, sinon le premier qui l'héberge.
if ($sgOwner === '' && $sgDomain !== '' && !isset($sgLookup[$_SESSION['user'] . '/' . $sgDomain])) {
    foreach ($sgLookup as $sgEntry) {
        if ($sgEntry['domain'] === $sgDomain) { $sgOwner = $sgEntry['user']; break; }
    }
}
$sgSelectedKey = ($sgOwner !== '' ? $sgOwner : $_SESSION['user']) . '/' . $sgDomain;
if (!isset($sgLookup[$sgSelectedKey])) {
    $sgSelectedKey = array_key_first($sgLookup) ?? '';
}
$sgSelected = $sgLookup[$sgSelectedKey] ?? [];
// Validation des identifiants de signatures avant toute écriture.
$sgCatalogue = is_array($sgPanel['catalogue'] ?? null) ? $sgPanel['catalogue'] : [];
if (!empty($sgPanel['catalogue_error'])) { $sgError = $sgError ?: (string) $sgPanel['catalogue_error']; }

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    verify_csrf($_POST); // Contrôle officiel HestiaCP.
    $action = $_POST['action'] ?? '';
    if (!is_string($action) || !in_array($action, ['save', 'purge', 'unban'], true)) {
        http_response_code(400);
        exit('Action incorrecte.');
    }
    try {
        if ($action === 'unban') {
            // Débannissement : IP validée ici et par la commande root ; confirmation explicite.
            $unbanIp = $_POST['ip'] ?? '';
            if (!is_string($unbanIp) || filter_var($unbanIp, FILTER_VALIDATE_IP) === false) {
                throw new RuntimeException('Adresse IP incorrecte.');
            }
            if (($_POST['confirm'] ?? '') !== 'oui') {
                throw new RuntimeException('Confirmation du débannissement nécessaire.');
            }
            $done = sg8gJson(['unban', $unbanIp]);
            $left = is_array($done['still_banned'] ?? null) ? $done['still_banned'] : [];
            if ($left) {
                throw new RuntimeException($unbanIp . ' reste bannie dans : ' . implode(', ', array_map('strval', $left)) . '.');
            }
            $sgSuccess = $unbanIp . ' débannie (Fail2ban et pare-feu HestiaCP). Les listes IP ne sont pas modifiées.';
        } elseif ($action === 'purge') {
            if (($_POST['confirm'] ?? '') !== 'oui') {
                throw new RuntimeException('Confirmation de purge nécessaire.');
            }
            sg8gJson(['purge']);
            $sgSuccess = 'Journaux SmallGuard purgés.';
        } else {
            $postedUser = $_POST['user'] ?? '';
            $postedDomain = $_POST['domain'] ?? '';
            if (!is_string($postedUser) || !is_string($postedDomain)
                || !isset($sgLookup[$postedUser . '/' . $postedDomain])) {
                throw new RuntimeException('Compte ou domaine non reconnu.');
            }
            $sgSelectedKey = $postedUser . '/' . $postedDomain;
            if (!isset($_POST['enabled'])) {
                [$rc, $output] = sg8gCommand(['disable', $postedUser, $postedDomain]);
            } else {
                $options = $_POST['options'] ?? [];
                $groupsSkipped = $_POST['skip'] ?? [];
                if (!is_array($options) || !is_array($groupsSkipped)
                    || !array_is_list($options) || !array_is_list($groupsSkipped)
                    || count($options) > count($sgOptions) || count($groupsSkipped) > count($sgGroups)) {
                    throw new RuntimeException('Options incorrectes.');
                }
                foreach ($options as $option) {
                    if (!is_string($option) || !isset($sgOptions[$option])) {
                        throw new RuntimeException('Option non autorisée.');
                    }
                }
                foreach ($groupsSkipped as $group) {
                    if (!is_string($group) || !isset($sgGroups[$group])) {
                        throw new RuntimeException('Groupe 8G invalide.');
                    }
                }
                // Aucun nom de règle ni chemin ne peut être utilisé pour injecter une directive Apache.
                $rawSkipped = $_POST['skip_rules'] ?? '';
                $rawExceptions = $_POST['rule_exceptions'] ?? '';
                if (!is_string($rawSkipped) || strlen($rawSkipped) > 3200
                    || !is_string($rawExceptions) || strlen($rawExceptions) > 6500) {
                    throw new RuntimeException('Liste des signatures ou exceptions trop longue.');
                }
                $ruleIds = [];
                foreach ($sgCatalogue as $item) {
                    if (is_array($item) && is_string($item['id'] ?? null)) {
                        $ruleIds[$item['id']] = true;
                    }
                }
                $skipIds = [];
                foreach (preg_split('/\r?\n/', trim($rawSkipped)) as $line) {
                    $line = trim($line);
                    if ($line === '') { continue; }
                    if (!isset($ruleIds[$line]) || strncmp($line, '8G-', 3) !== 0) {
                        throw new RuntimeException('Identifiant 8G désactivé inconnu.');
                    }
                    $skipIds[$line] = true;
                }
                if (count($skipIds) > count($ruleIds)) { throw new RuntimeException('Trop de signatures exclues.'); }
                $exceptions = [];
                foreach (preg_split('/\r?\n/', trim($rawExceptions)) as $line) {
                    $line = trim($line);
                    if ($line === '') { continue; }
                    $parts = explode('|', $line, 3);
                    if (count($parts) !== 3 || !isset($ruleIds[$parts[0]])
                        || !in_array($parts[1], ['*','GET','POST','HEAD','OPTIONS','PUT','PATCH','DELETE'], true)
                        || !preg_match('#^/[A-Za-z0-9_./~+\-]{1,179}$#D', $parts[2])
                        || str_starts_with($parts[2], '//') || str_contains($parts[2], '/../')
                        || str_contains($parts[2], '/./') || stripos($parts[2], '%2f') !== false
                        || stripos($parts[2], '%5c') !== false || stripos($parts[2], '%00') !== false) {
                        throw new RuntimeException('Exception invalide : attendu REGLE|METHODE|/chemin-exact.');
                    }
                    $exceptions[$line] = true;
                }
                if (count($exceptions) > 24) { throw new RuntimeException('Maximum 24 exceptions.'); }
                $options = array_unique($options);
                $args = ['enable', $postedUser, $postedDomain];
                foreach ($sgDefaults as $defaultOption) {
                    if (!in_array($defaultOption, $options, true)) {
                        $args[] = '--without';
                        $args[] = $defaultOption;
                    }
                }
                foreach ($options as $option) {
                    if (!in_array($option, $sgDefaults, true)) {
                        $args[] = '--with';
                        $args[] = $option;
                    }
                }
                foreach (array_unique($groupsSkipped) as $group) {
                    $args[] = '--skip-group';
                    $args[] = $group;
                }
                foreach ($skipIds as $id => $_) {
                    $args[] = '--skip-rule';
                    $args[] = $id;
                }
                foreach ($sgRecommendedSkipped as $id) {
                    if (!isset($skipIds[$id])) {
                        $args[] = '--enable-rule';
                        $args[] = $id;
                    }
                }
                foreach ($exceptions as $line => $_) {
                    $args[] = '--except';
                    $args[] = $line;
                }
                [$rc, $output] = sg8gCommand($args);
            }
            if ($rc !== 0) {
                throw new RuntimeException(substr($output, 0, 450));
            }
            $sgSuccess = 'Configuration Apache enregistrée et rechargée pour ' . $postedDomain . '.';
            // Mise à jour de l'inventaire après changement.
            $sgAll = sg8gJson(['domains']);
            $sgLookup = sg8gLookup($sgAll);
        }
    } catch (Throwable $e) {
        $sgError = $e->getMessage();
    }
    $sgSelected = $sgLookup[$sgSelectedKey] ?? [];
}

$sgTab = $_GET['tab'] ?? 'protection';
if (!is_string($sgTab) || !in_array($sgTab, ['protection', 'activity', 'bans', 'advanced', 'autoban', 'info'], true)) {
    $sgTab = 'protection';
}
$sgFilterDomain = $_GET['filter_domain'] ?? '';
// Activité : vue du domaine sélectionné par défaut, vue globale sur demande.
$sgScope = ($_GET['scope'] ?? '') === 'all' ? 'all' : 'site';
$sgFilterRule = $_GET['rule'] ?? '';
$sgFilterIp = $_GET['ip'] ?? '';
$sgFilterUrl = $_GET['url'] ?? '';
$sgFilterSince = $_GET['since'] ?? '';
$sgFilterUntil = $_GET['until'] ?? '';
foreach (['sgFilterDomain' => '/^[a-zA-Z0-9.-]{0,253}$/D',
          'sgFilterRule' => '/^[A-Z0-9_-]{0,40}$/D',
          'sgFilterIp' => '/^[0-9a-fA-F:.]{0,45}$/D',
          'sgFilterUrl' => '/^[A-Za-z0-9\/_~.%+:-]{0,160}$/D',
          'sgFilterSince' => '/^(?:20[0-9]{2}-[01][0-9]-[0-3][0-9])?$/D',
          'sgFilterUntil' => '/^(?:20[0-9]{2}-[01][0-9]-[0-3][0-9])?$/D'] as $key => $regex) {
    if (!is_string($$key) || !preg_match($regex, $$key)) { $$key = ''; }
}
// État du moteur : déjà fourni par l'appel « panel ».
$sgEngine = is_array($sgPanel['status'] ?? null) ? $sgPanel['status'] : ['ready' => false];
if (empty($sgEngine['ready'])) { $sgError = $sgError ?: 'Moteur 8G non disponible.'; }
// Thème HestiaCP : même logique que templates/includes/css.php (thème utilisateur, sinon thème système).
$sgThemeName = !empty($_SESSION['userTheme']) ? $_SESSION['userTheme'] : ($_SESSION['THEME'] ?? 'default');
$sgDark = is_string($sgThemeName) && $sgThemeName === 'dark';
// Synthèse 24 h en lecture seule ; son absence ne bloque jamais le panneau.
// Un seul domaine sur le serveur : la vue globale n'apporte rien.
if (!$sgSelected || count($sgLookup) < 2) {
    $sgScope = $sgSelected ? 'site' : 'all';
}
$sgSiteScope = $sgTab === 'activity' && $sgScope === 'site';
$sgStats = [];
if ($sgTab === 'protection' || $sgTab === 'activity') {
    $args = ['stats', '--hours', '24'];
    if ($sgSiteScope) { $args[] = '--domain'; $args[] = $sgSelected['domain']; }
    try { $sgStats = sg8gJson($args); }
    catch (Throwable $e) { $sgStats = []; }
}
$sgDiagnostic = [];
if ($sgTab === 'advanced' && $sgSelected) {
    try { $sgDiagnostic = sg8gJson(['diagnose', $sgSelected['user'], $sgSelected['domain']]); }
    catch (Throwable $e) { $sgError = $sgError ?: 'Diagnostic indisponible : '.$e->getMessage(); }
}
$sgEvents = [];
if ($sgTab === 'activity') {
    $args = ['logs', '--json', '--limit', '150'];
    foreach (['domain' => $sgSiteScope ? $sgSelected['domain'] : $sgFilterDomain, 'rule' => $sgFilterRule,
              'ip' => $sgFilterIp, 'url' => $sgFilterUrl, 'since' => $sgFilterSince, 'until' => $sgFilterUntil] as $flag => $val) {
        if ($val !== '') { $args[] = '--' . $flag; $args[] = $val; }
    }
    try { $sgEvents = sg8gJson($args); }
    catch (Throwable $e) { $sgError = $sgError ?: $e->getMessage(); }
}

// Bannissements : période 24 h ou 7 jours, fiche d'une IP à la demande.
$sgBans = [];
$sgBansPeriod = ($_GET['period'] ?? '') === '7d' ? 168 : 24;
$sgBanIp = '';
$sgBanLookup = [];
if ($sgTab === 'bans') {
    try { $sgBans = sg8gJson(['bans', '--hours', (string) $sgBansPeriod]); }
    catch (Throwable $e) { $sgError = $sgError ?: 'Bannissements indisponibles : ' . $e->getMessage(); }
    $askedIp = $_GET['ip'] ?? ($_POST['ip'] ?? '');
    if (is_string($askedIp) && $askedIp !== '') {
        if (filter_var($askedIp, FILTER_VALIDATE_IP) === false) {
            $sgError = $sgError ?: 'Adresse IP incorrecte.';
        } else {
            $sgBanIp = $askedIp;
            try { $sgBanLookup = sg8gJson(['lookup', $askedIp]); }
            catch (Throwable $e) { $sgError = $sgError ?: $e->getMessage(); }
        }
    }
}

include $hestia . '/web/templates/header.php';
$panel = top_panel(empty($_SESSION['look']) ? $_SESSION['user'] : $_SESSION['look'], $TAB);
include __DIR__ . '/view.php';
include $hestia . '/web/templates/footer.php';
