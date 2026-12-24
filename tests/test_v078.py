# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.45 : mêmes chiffres clés, au même endroit, sur tous les onglets."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / 'panel'
PRE = """<?php error_reporting(E_ALL); ini_set('display_errors', '1');
function sg8gEscape($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$_SESSION=['token'=>'x']; $sgAdmin=true; $sgDark=false; $sgError=$sgSuccess=''; $sgVersion='0.4.46';
"""
PAGE = PRE + """
$i = file_get_contents('%(panel)s/index.php'); $a = strpos($i, '$sgOptions = ['); eval(substr($i, $a, strpos($i, "\\$sgError = '';") - $a));
$sgTab = $argv[1]; $sgScope = $argv[2]; $sgEngine = ['ready'=>true, 'signature_count'=>121, 'version'=>'1.5']; $sgCatalogue = [];
$sgSelected = ['user'=>'u','domain'=>'a.test','active'=>true,'needs_reapply'=>false,'generator_version'=>'0.4.46','options'=>[],'skip'=>[],'skip_rules'=>[],'exceptions'=>[]];
$sgAll = $argv[3] === 'vide' ? [] : [$sgSelected, ['domain'=>'b.test','active'=>false] + $sgSelected]; if (!$sgAll) { $sgSelected = []; }
$sgLookup = []; $sgDiagnostic = []; $sgEvents = []; $sgBans = []; $sgBansPeriod = 24; $sgBanIp = ''; $sgBanLookup = [];
$sgStats = $argv[3] === 'vide' ? [] : ['total'=>2261,'unique_ips'=>384,'unique_rules'=>12,'domains'=>['a.test'=>2261],'hourly'=>[1,1410],'top'=>[['id'=>'SG-EMPTY-UA','name'=>'<b>x</b>','count'=>1232]],'top_ips'=>[]];
$sgFilterDomain = $sgFilterUrl = $sgFilterIp = $sgFilterRule = $sgFilterSince = $sgFilterUntil = '';
require '%(panel)s/view.php';
""" % {'panel': PANEL}
TABS = ('protection', 'activity', 'bans', 'advanced', 'autoban', 'info')


@unittest.skipUnless(shutil.which('php'), 'php absent')
class ChiffresCles(unittest.TestCase):
    def page(self, tab, scope='all', data='plein'):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / 'p.php'
            script.write_text(PAGE, encoding='utf-8')
            run = subprocess.run(['php', str(script), tab, scope, data], capture_output=True, text=True, timeout=30)
        self.assertEqual(0, run.returncode, run.stdout[-600:] + run.stderr[-600:])
        for word in ('Warning', 'Deprecated', 'Notice:'):
            self.assertNotIn(word, run.stdout, tab)
        return run.stdout

    def test_quatre_cartes_sous_le_menu(self):
        for tab in TABS:
            for scope in ('all', 'site'):
                html = self.page(tab, scope)
                self.assertEqual(1, html.count('class="sgw-kpis"'), tab)
                self.assertEqual(4, len(re.findall(r'class="sgw-card sgw-kpi"', html)), tab)
                self.assertLess(html.index('class="sgw-tabs"'), html.index('class="sgw-kpis"'), tab)

    def test_sans_donnees(self):
        for tab in TABS:
            self.assertIn('class="sgw-kpis"', self.page(tab, data='vide'), tab)

    def test_valeurs_et_echappement(self):
        html = self.page('protection')
        self.assertIn('>1 / 2</span>', html)
        self.assertIn('1 sans protection', html)
        self.assertIn('2\u202f261', html)
        self.assertNotIn('<b>x</b>', html)

    def test_acces_direct_et_installation(self):
        run = subprocess.run(['php', '-r', 'require $argv[1]; echo "ouvert";', str(PANEL / 'kpis.php')], capture_output=True, text=True, timeout=30)
        self.assertNotIn('ouvert', run.stdout)
        self.assertIn('publish "$SOURCE/panel/kpis.php" "$WEB/kpis.php" 0644', (ROOT / 'install.sh').read_text())
        self.assertIn('kpis.php', (ROOT / 'uninstall.sh').read_text())


if __name__ == '__main__':
    unittest.main()
