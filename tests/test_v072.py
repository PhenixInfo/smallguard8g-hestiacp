# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.37 : IP les plus bloquées dans l'onglet Activité (tous domaines et par domaine)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg8g
from test_stats import NOW, line


class TopIp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / 'blocked.log'
        self.patches = [patch.object(sg8g, 'LOG', self.log),
                        patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules')]
        for item in self.patches:
            item.start()
        rows = []
        # Scanner : 6 blocages sur 3 domaines ; deuxième IP : 4 sur un domaine ; 5 autres IP : 1 chacune.
        for i, domain in enumerate(['a.test', 'b.test', 'c.test', 'a.test', 'a.test', 'b.test']):
            rows.append(line(100 - i, domain=domain, ip='198.51.100.9', rule='SG-EMPTY-UA'))
        for i in range(4):
            rows.append(line(80 - i, domain='a.test', ip='2001:db8::7', rule='8G-URI-042' if i else 'SG-LEAK'))
        for i in range(5):
            rows.append(line(50 - i, domain='c.test', ip='203.0.113.%d' % (10 + i)))
        rows.append(line(60 * 30, ip='192.0.2.1'))  # hors fenêtre
        self.log.write_text(''.join(sorted(rows, key=lambda row: row.split('|')[1])))  # ordre d'écriture d'Apache

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.tmp.cleanup()

    def test_tous_domaines(self):
        s = sg8g.log_stats(24, NOW)
        self.assertEqual(15, s['total'])
        self.assertEqual(7, s['unique_ips'])
        self.assertEqual(5, len(s['top_ips']))
        first, second = s['top_ips'][:2]
        self.assertEqual(('198.51.100.9', 6, 3, 'SG-EMPTY-UA'), (first['ip'], first['count'], first['domains'], first['rule']))
        self.assertEqual(('2001:db8::7', 4, 1, '8G-URI-042'), (second['ip'], second['count'], second['domains'], second['rule']))
        self.assertTrue(first['rule_name'])

    def test_un_domaine(self):
        s = sg8g.log_stats(24, NOW, domain='a.test')
        self.assertEqual([('2001:db8::7', 4), ('198.51.100.9', 3)], [(t['ip'], t['count']) for t in s['top_ips']])
        self.assertEqual(1, s['top_ips'][1]['domains'])

    def test_journal_vide(self):
        self.log.write_text('')
        self.assertEqual([], sg8g.log_stats(24, NOW)['top_ips'])


PHP = r'''<?php
function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
$d = json_decode(file_get_contents('php://stdin'), true);
$_SESSION=['token'=>'jeton']; $sgEngine=['ready'=>true,'signature_count'=>121,'version'=>'1.5'];
$sgAdmin=true; $sgVersion='0.4.37'; $sgOptions=['data_leak'=>'x']; $sgDefaults=['data_leak'];
$sgGroups=[]; $sgCatalogue=[]; $sgRecommendedSkipped=[];
$sgSelected=$d['selected']; $sgAll=$d['all']; $sgLookup=[];
foreach ($sgAll as $x) { $sgLookup[$x['user'].'/'.$x['domain']]=$x; }
$sgTab='activity'; $sgScope=$d['scope']; $sgError=''; $sgSuccess=''; $sgDiagnostic=[]; $sgDark=false;
$sgStats=['total'=>10,'unique_ips'=>4,'unique_rules'=>2,'domains'=>['autre0.fr'=>6,'exemple.fr'=>4],'hourly'=>array_fill(0,24,0),'top'=>[],'top_ips'=>$d['top']];
$sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=$d['filter_ip']; $sgFilterRule=''; $sgFilterSince=''; $sgFilterUntil='';
$sgEvents=[];
require '__VIEW__';
'''.replace('__VIEW__', str(ROOT / 'panel' / 'view.php'))

TOP = [{'ip': '198.51.100.9', 'count': 4, 'domains': 2, 'rule': 'SG-EMPTY-UA', 'rule_name': 'User-Agent absent'},
       {'ip': '2001:db8::7', 'count': 2, 'domains': 1, 'rule': 'SG-LEAK', 'rule_name': 'Secrets'},
       {'ip': '<script>', 'count': 1, 'domains': 1, 'rule': '', 'rule_name': ''}]


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Rendu(unittest.TestCase):
    def render(self, scope, top=TOP, filter_ip=''):
        selected = {'user': 'admin', 'domain': 'exemple.fr', 'active': True, 'options': ['data_leak'],
                    'skip': [], 'skip_rules': [], 'exceptions': []}
        data = {'selected': selected, 'all': [selected, dict(selected, domain='autre0.fr', user='client')],
                'scope': scope, 'top': top, 'filter_ip': filter_ip}
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / 'render.php'
            script.write_text(PHP, encoding='utf-8')
            result = subprocess.run(['php', str(script)], input=json.dumps(data), capture_output=True, text=True, timeout=10)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn('Warning', result.stdout + result.stderr)
        return result.stdout

    def test_tous_domaines(self):
        html = self.render('all')
        self.assertIn('IP les plus bloquées', html)
        self.assertIn('<code>198.51.100.9</code> <small>2 domaines</small>', html)
        self.assertIn('<code>2001:db8::7</code> <small>1 domaine</small>', html)
        self.assertIn('ip=198.51.100.9', html)
        self.assertIn('tab=bans&amp;ip=198.51.100.9', html)
        self.assertIn('aria-label="Fiche de 198.51.100.9"', html)
        self.assertNotIn('<script>', html.split('IP les plus bloquées')[1])

    def test_vue_du_domaine(self):
        html = self.render('site', filter_ip='2001:db8::7')
        self.assertIn('<code>198.51.100.9</code> <small>SG-EMPTY-UA</small>', html)
        self.assertRegex(html, r'ip=2001%3Adb8%3A%3A7[^"]*"\s*aria-current="true"')

    def test_sans_blocage(self):
        html = self.render('all', top=[])
        self.assertIn('Aucune IP bloquée sur la période.', html)


if __name__ == '__main__':
    unittest.main()
