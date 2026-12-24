# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.36 : totaux des listes IP (compteur et tableau) et cohérence des chiffres de l'onglet Bannissements."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import sg8g
from test_v067 import IPSET_T, IPTABLES, NOW, Fixture

EXTRA_SETS = IPSET_T + """Name: f2b-sshd
Type: hash:ip
Header: family inet hashsize 1024 maxelem 65536
Number of entries: 12
Name: docker-local
Type: hash:net
Header: family inet hashsize 64 maxelem 100
Number of entries: 3
"""
EXTRA_RULES = IPTABLES.replace(
    "    4821   289260 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set blacklist src\n",
    "    4821   289260 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set blacklist src\n"
    "      90     5400 REJECT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            multiport dports 22 match-set f2b-sshd src reject-with icmp-port-unreachable\n"
    "       7      420 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set fantome src\n")


class Totaux(Fixture):
    def setUp(self):
        super().setUp()
        base = sg8g.tool_output

        def tool(args, timeout=5):
            if args[:2] == ['ipset', 'list']:
                return EXTRA_SETS
            if args[0] == 'iptables':
                return EXTRA_RULES
            return base(args, timeout)
        sg8g.tool_output = tool

    def test_somme_du_tableau_egale_le_compteur(self):
        data = sg8g.bans_overview(24, now=NOW)
        lists = {item['name']: item for item in data['lists']}
        self.assertEqual(sum(item['packets'] or 0 for item in data['lists']), data['network']['ipset']['packets'])
        self.assertEqual(4821 + 90 + 7, data['network']['ipset']['packets'])
        self.assertEqual(sum(item['bytes'] or 0 for item in data['lists']), data['network']['ipset']['bytes'])

    def test_listes_hors_hestiacp(self):
        lists = {item['name']: item for item in sg8g.bans_overview(24, now=NOW)['lists']}
        self.assertEqual(('fail2ban', 12, 90, False), (lists['f2b-sshd']['kind'], lists['f2b-sshd']['entries'], lists['f2b-sshd']['packets'], lists['f2b-sshd']['declared']))
        self.assertEqual(('other', 3, None), (lists['docker-local']['kind'], lists['docker-local']['entries'], lists['docker-local']['packets']))
        self.assertEqual((False, None, 7), (lists['fantome']['loaded'], lists['fantome']['entries'], lists['fantome']['packets']))
        self.assertNotIn('blacklist-tmp', lists)
        self.assertTrue(lists['blacklist']['declared'])

    def test_ordre_par_paquets(self):
        names = [item['name'] for item in sg8g.bans_overview(24, now=NOW)['lists']]
        self.assertEqual(['blacklist', 'f2b-sshd', 'fantome'], names[:3])

    def test_pas_d_alerte_pour_les_listes_hors_hestiacp(self):
        texts = ' '.join(item['text'] for item in sg8g.bans_overview(24, now=NOW)['health'])
        self.assertNotIn('docker-local', texts)
        self.assertNotIn('f2b-sshd', texts)


RENDER = r'''<?php
function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
$sgBans = json_decode(file_get_contents($argv[2]), true); $sgBanLookup = []; $sgBanIp = '';
$sgBansPeriod = 24; $activityAllUrl = '?tab=activity';
$base = '/list/smallguard8g/'; $siteParams = ['user' => 'u', 'domain' => 'd.fr']; $_SESSION = ['token' => 'x'];
require $argv[1];
'''


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Rendu(Totaux):
    def test_kpi_et_pied_de_tableau(self):
        (self.tmp / 'render.php').write_text(RENDER)
        (self.tmp / 'data.json').write_text(json.dumps(sg8g.bans_overview(24, now=NOW)))
        run = subprocess.run(['php', str(self.tmp / 'render.php'), str(ROOT / 'panel' / 'bans.php'), str(self.tmp / 'data.json')],
                             capture_output=True, text=True, timeout=30)
        html = run.stdout
        self.assertNotIn('Warning', html + run.stderr)
        self.assertIn('19 303\u00a0entrées · 6\u00a0listes', html)  # compteur « Listes IP »
        self.assertIn('<span class="sgw-stat-value">4 918</span>', html)
        foot = html.split('<tfoot>')[1].split('</tfoot>')[0]
        self.assertIn('6 listes', foot)
        self.assertIn('(2 non chargées)', foot)
        self.assertIn('<strong>19 303</strong>', foot)
        self.assertIn('<strong>4 918</strong>', foot)
        self.assertIn('Fail2ban (action ipset)', html)
        self.assertIn('règle hors HestiaCP', html)
        self.assertIn('bans sur 24 h', html)
        self.assertIn('class="is-total"', html)


if __name__ == '__main__':
    unittest.main()
