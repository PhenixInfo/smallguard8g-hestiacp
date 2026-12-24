# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.18 : injections renforcées par défaut, comptes réels, nouveaux défauts pré-cochés."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')
CATALOGUE = sg8g.rules_catalogue(RAW)


def render(generator, pending, active=True, options=None):
    """Panneau rendu avec le vrai catalogue et les vrais réglages par défaut."""
    if options is None:
        options = ['data_leak', 'indexes', 'nosniff', 'trace', 'referrer_policy', 'cms']
    data = {
        'catalogue': CATALOGUE, 'defaults': list(sg8g.DEFAULT_OPTIONS),
        'options': {k: k for k in sorted(sg8g.ALL_OPTIONS)},
        'selected': {'user': 'admin', 'domain': 'exemple.fr', 'active': active, 'needs_reapply': pending,
                     'generator_version': generator, 'options': options,
                     'skip': [], 'skip_rules': ['8G-UA-003', '8G-RH-001'], 'exceptions': []},
    }
    php = r'''<?php
    function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
    $d = json_decode(file_get_contents('php://stdin'), true);
    $_SESSION=['token'=>'jeton']; $sgEngine=['ready'=>true,'signature_count'=>121,'version'=>'1.5'];
    $sgAdmin=true; $sgVersion='0.4.18';
    $sgOptions=$d['options']; $sgDefaults=$d['defaults'];
    $sgGroups=['QS'=>'Paramètres URL','URI'=>'Chemins URL','UA'=>'Agents utilisateurs','RH'=>'Hôtes distants','REF'=>'En-têtes Referer','METHOD'=>'Méthodes HTTP'];
    $sgCatalogue=$d['catalogue']; $sgRecommendedSkipped=['8G-UA-003','8G-RH-001'];
    $sgSelected=$d['selected']; $sgAll=[$sgSelected]; $sgLookup=['admin/exemple.fr'=>$sgSelected];
    $sgTab='protection'; $sgError=''; $sgSuccess=''; $sgDiagnostic=[]; $sgDark=false; $sgStats=[];
    $sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=''; $sgFilterRule=''; $sgFilterSince=''; $sgFilterUntil=''; $sgEvents=[];
    require '__VIEW__';
    '''.replace('__VIEW__', str(ROOT / 'panel' / 'view.php'))
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / 'render.php'
        script.write_text(php, encoding='utf-8')
        result = subprocess.run(['php', str(script)], input=json.dumps(data), capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout


def checked(html, key):
    tag = re.search(r'<input[^>]*name="options\[\]" value="' + key + r'"[^>]*>', html).group(0)
    return ' checked' in tag


class Defauts(unittest.TestCase):
    def test_injections_par_defaut(self):
        self.assertIn('sg_injections', sg8g.DEFAULT_OPTIONS)
        index = (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8')
        self.assertEqual(1, index.count("'sg_core', 'sg_injections'"))

    def test_seuil_de_reenregistrement(self):
        with tempfile.TemporaryDirectory() as tmp:
            for version, expected in [('0.4.17', True), ('0.4.22', True), ('0.4.27', True), ('0.4.31', True), ('0.4.47', True), ('0.4.48', False)]:
                for path in sg8g.get_paths(Path(tmp)):
                    path.write_text('# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_GENERATOR=' + version + '\n')
                self.assertEqual(expected, sg8g.config_info(Path(tmp))['needs_reapply'], version)


class Panneau(unittest.TestCase):
    def test_comptes_reels(self):
        html = render('0.4.18', False)
        own = sum(r['family'] != '8G' for r in CATALOGUE)
        self.assertIn(f'{121 + own} règles : 121 signatures 8G v1.5 et {own} règles SmallGuard', html)
        self.assertNotIn('· 121 signatures</p>', html)
        active = int(re.search(r'<strong>([0-9]+)</strong> règles actives sur', html).group(1))
        self.assertLess(active, 121 + own)
        self.assertGreater(active, 119)

    def test_nouveaux_defauts_precoches(self):
        html = render('0.4.15', True)
        for key in ('sg_core', 'hide_powered_by', 'sg_injections', 'cms'):
            self.assertTrue(checked(html, key), key)
        self.assertIn('3 nouvelle(s) protection(s) cochée(s)', html)
        self.assertIn('data-sgw-prefilled', html)
        self.assertFalse(checked(html, 'apache_decode'))

    def test_depuis_0417_seule_l_injection(self):
        html = render('0.4.17', True)
        self.assertIn('1 nouvelle(s) protection(s) cochée(s)', html)
        self.assertTrue(checked(html, 'sg_injections'))
        self.assertFalse(checked(html, 'hide_powered_by'))  # déjà décochée volontairement en 0.4.17

    def test_ancien_generique_recoit_cms(self):
        html = render('0.4.20', True, options=['data_leak', 'sg_core', 'sg_injections', 'hide_powered_by'])
        self.assertTrue(checked(html, 'cms'))
        self.assertIn('1 nouvelle(s) protection(s) cochée(s)', html)
        self.assertIn('Protections WordPress et PrestaShop', html)
        self.assertNotIn('name="profile"', html)

    def test_a_jour_rien_d_impose(self):
        html = render('0.4.18', False)
        self.assertNotIn('nouvelle(s) protection(s)', html)
        self.assertFalse(checked(html, 'sg_injections'))


if __name__ == '__main__':
    unittest.main()
