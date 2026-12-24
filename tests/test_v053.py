# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.13 : documentation Auto-Ban, sans activation ni commande serveur."""
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ExtractHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tabs = []
        self.codes = {}
        self.buttons = []
        self.cur_code = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == 'a' and d.get('class') == 'sgw-tab':
            self.tabs.append(d.get('href'))
        if tag == 'code' and (d.get('id') or '').startswith('sgw-ab-'):
            self.cur_code = d['id']
            self.codes[self.cur_code] = ''
        if tag == 'button' and 'data-sgw-ab-copy' in d:
            self.buttons.append(d.get('data-sgw-ab-copy'))

    def handle_data(self, data):
        if self.cur_code is not None:
            self.codes[self.cur_code] += data

    def handle_entityref(self, name):
        if self.cur_code is not None:
            import html
            self.codes[self.cur_code] += html.unescape('&'+name+';')

    def handle_endtag(self, tag):
        if tag == 'code':
            self.cur_code = None


class AutoBanGuide(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        php = r'''<?php
            function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
            $_SESSION=['token'=>'essai'];
            $sgEngine=['ready'=>true,'signature_count'=>121,'version'=>'1.5'];
            $sgAdmin=true;$sgDefaults=[];
            $sgRecommendedSkipped=[];$sgSelected=['user'=>'admin','domain'=>'example.test','active'=>false];
            $sgOptions=[];$sgGroups=[];$sgCatalogue=[];
            $sgAll=[$sgSelected];$sgLookup=['admin/example.test'=>$sgSelected];
            $sgTab='autoban';$sgError='';$sgSuccess='';$sgDiagnostic=[];$sgVersion='0.4.13';
            $sgFilterDomain='';$sgFilterUrl='';$sgFilterIp='';$sgFilterRule='';$sgFilterSince='';$sgFilterUntil='';$sgEvents=[];
            require ''' + json.dumps(str(ROOT/'panel/view.php')) + ';'
        p = subprocess.run(['php'],input=php,capture_output=True,text=True)
        if p.returncode: raise AssertionError(p.stderr)
        cls.html = p.stdout
        cls.page = ExtractHTML()
        cls.page.feed(cls.html)

    def test_onglet_apres_reglages(self):
        # V0.4.30 : « Bannissements » entre Activité et Catalogue.
        self.assertEqual(6,len(self.page.tabs))
        self.assertIn('tab=bans',self.page.tabs[2])
        self.assertIn('tab=advanced',self.page.tabs[3])
        self.assertIn('tab=autoban',self.page.tabs[4])
        self.assertIn('Auto-Ban avec Fail2ban',self.html)

    def test_boutons_copie_et_code(self):
        # V0.4.20 : force brute ; V0.4.24 : mode paranoïaque, avant la vérification.
        ids=['filtre','action','jail','connexion','paranoiaque','piege', 'verification','activation','desactivation']
        self.assertEqual(ids,self.page.buttons)
        self.assertEqual(['sgw-ab-'+x for x in ids], list(self.page.codes))
        for code in self.page.codes.values():
            self.assertTrue(code.strip())
            check = subprocess.run(['bash','-n'], input=code,capture_output=True,text=True)
            self.assertEqual(0,check.returncode,check.stderr)

    def test_jail_desactivee_et_ipv4(self):
        jail=self.page.codes['sgw-ab-jail']
        action=self.page.codes['sgw-ab-action']
        self.assertIn('enabled = false',jail)
        self.assertIn('maxretry = 5',jail)
        self.assertIn('findtime = 120',jail)
        self.assertIn('bantime = 900',jail)
        self.assertIn('80,443 TCP',action)
        self.assertIn('action = smallguard8g[name=SG8G]',jail)
        self.assertIn('<IP4>',self.page.codes['sgw-ab-filtre'])
        self.assertNotIn('<HOST>',self.page.codes['sgw-ab-filtre'])

    def test_regex_en_simulation_apres_extraction_date(self):
        # Test du filtrage de la ligne sans horodatage (datepattern ISO8601).
        filt=self.page.codes['sgw-ab-filtre']
        exp=re.search(r'^failregex\s*=\s*(.*)$',filt,re.M).group(1)
        exp=exp.replace('<IP4>',r'(?P<host>(?:\d{1,3}\.){3}\d{1,3})')
        compiled=re.compile(exp)
        base='SG8G||example.fr|203.0.113.45|{}|-|-|GET|/.env|{}'
        for rule in ['SG-LEAK','SG-FILE-BACKUP','SG-DB-DUMP','SG-WP-UPLOAD','SG-PS-UPLOAD']:
            self.assertIsNotNone(compiled.fullmatch(base.format(rule,'403')),rule)
        for rule, status in [('8G-QS-001','403'),('SG-LEAK','404'),('SG-LEAK','503'),('SG-WP-AUTHOR','403')]:
            self.assertIsNone(compiled.fullmatch(base.format(rule,status)))
        self.assertIsNone(compiled.fullmatch('SG8G||example.fr|203.0.113.45|SG-LEAK|-|-|GET|/evil|403\nSG8G||x'))

    def test_jamais_execution_automatique(self):
        p=(ROOT/'panel/autoban.php').read_text()
        self.assertNotIn('shell_exec(',p)
        self.assertNotIn('exec(',p)
        self.assertNotIn('system(',p)
        self.assertNotIn('sg8gCommand(',p)
        self.assertNotIn('$_POST',p)
        self.assertIn("in_array($sgTab, ['protection', 'activity', 'bans', 'advanced', 'autoban', 'info'], true)", (ROOT/'panel/index.php').read_text())
        self.assertIn('navigator.clipboard.writeText', (ROOT/'panel/ui.js').read_text())

    def test_deploiement_et_suppression_du_guide(self):
        inst=(ROOT/'install.sh').read_text()
        self.assertIn('publish "$SOURCE/panel/autoban.php" "$WEB/autoban.php" 0644',inst)
        self.assertNotIn('/etc/fail2ban',inst)
        self.assertIn('autoban.php', (ROOT/'uninstall.sh').read_text())
        self.assertEqual((ROOT / 'VERSION').read_text().strip(), (ROOT/'app/VERSION').read_text().strip())


if __name__ == '__main__':
    unittest.main()
