#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.34 : tri des tableaux, liste qui bloque le plus et pictogrammes de l'onglet Bannissements."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / 'panel'

RENDER = r'''<?php
function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
$sgBans = json_decode(file_get_contents($argv[2]), true);
$sgBansPeriod = 24; $sgBanIp = ''; $sgBanLookup = []; $sgStats = ['total' => 3, 'unique_ips' => 2];
$base = '/list/smallguard8g/'; $siteParams = ['user' => 'u', 'domain' => 'd.fr']; $_SESSION = ['token' => 'x'];
require $argv[1];
'''

BANS = {
    'available': True, 'period_hours': 24, 'generated': 1765400000,
    'network': {'available': True, 'policy': 10, 'rules': 5, 'ipset': 300, 'fail2ban': 7, 'total': 322,
                'policy_bytes': 1, 'rules_bytes': 1, 'ipset_bytes': 1, 'fail2ban_bytes': 1, 'total_bytes': 4, 'top': []},
    'current': [
        {'ip': '203.0.113.9', 'jail': 'sshd', 'chain': 'SSH', 'since': 1765390000, 'until': 'permanent', 'count': 3},
        {'ip': '198.51.100.7', 'jail': 'smallguard8g', 'chain': 'SG8G', 'since': 1765399000, 'until': 1765403000, 'count': 1},
    ],
    'events': [], 'jails': [], 'histogram': [0] * 24, 'repeat': [], 'networks': [], 'chains': [],
    'lists': [
        {'name': 'petite', 'entries': 99999, 'packets': 12, 'rule': 'DROP', 'source': 'Fichier', 'family': 'IPv4', 'loaded': True},
        {'name': 'active', 'entries': 50, 'packets': 288, 'rule': 'DROP', 'source': 'Pays', 'family': 'IPv4', 'loaded': True},
        {'name': 'vide', 'entries': None, 'packets': None, 'rule': '', 'source': 'Fichier', 'family': 'IPv4', 'loaded': False},
    ],
    'totals': {}, 'health': [],
}


@unittest.skipUnless(shutil.which('php'), 'php absent')
class BansUiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        (cls.tmp / 'render.php').write_text(RENDER)
        (cls.tmp / 'bans.json').write_text(json.dumps(BANS))
        run = subprocess.run(['php', str(cls.tmp / 'render.php'), str(PANEL / 'bans.php'), str(cls.tmp / 'bans.json')],
                             capture_output=True, text=True, timeout=30)
        cls.html, cls.err = run.stdout, run.stderr

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_rendu_sans_avertissement(self):
        self.assertNotIn('Warning', self.html + self.err)
        self.assertNotIn('Fatal', self.html + self.err)

    def test_tableaux_triables(self):
        self.assertGreaterEqual(self.html.count('data-sgw-sortable'), 2)
        self.assertIn('data-sgw-nosort', self.html)
        self.assertIn('data-sort="1765390000"', self.html)
        js = (PANEL / 'ui.js').read_text()
        self.assertIn('table[data-sgw-sortable]', js)
        self.assertIn("'ascending'", js)
        self.assertIn('.sgw-sort', (PANEL / 'style.css').read_text())

    def test_liste_qui_bloque_le_plus_en_tete(self):
        first = self.html.index('<strong>active</strong>')
        self.assertLess(first, self.html.index('<strong>petite</strong>'))
        self.assertLess(self.html.index('<strong>petite</strong>'), self.html.index('<strong>vide</strong>'))
        self.assertEqual(1, self.html.count('bloque le plus'))
        self.assertIn('Listes qui bloquent le plus', self.html)

    def test_pictogramme_fiche(self):
        self.assertNotIn('>Fiche</a>', self.html)
        self.assertIn('class="sgw-icon-btn"', self.html)
        self.assertIn('aria-label="Fiche de 203.0.113.9"', self.html)
        self.assertIn('fa-magnifying-glass', self.html)


if __name__ == '__main__':
    unittest.main()
