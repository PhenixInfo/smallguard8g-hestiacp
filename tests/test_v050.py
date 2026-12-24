# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.10 : version unique, migration et cookies de consentement."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('sg8g_v050', ROOT / 'app' / 'sg8g.py')
sg8g = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sg8g)


class VersionEtMigration(unittest.TestCase):
    def test_version_unique(self):
        self.assertEqual((ROOT / 'VERSION').read_text().strip(), sg8g.GENERATOR_VERSION)
        self.assertEqual((ROOT / 'VERSION').read_text().strip(), (ROOT/'app'/'VERSION').read_text().strip())
        menu = (ROOT/'panel'/'menu.php').read_text()
        self.assertNotIn('0490', menu)
        self.assertIn("/usr/local/lib/smallguard8g/VERSION", menu)
        self.assertIn("$SOURCE/app/VERSION", (ROOT/'install.sh').read_text())

    def test_nouvelle_configuration_marquee(self):
        rules = (ROOT/'app'/'8g.rules').read_text()
        configuration = sg8g.render(rules, list(sg8g.DEFAULT_OPTIONS), (),
                                     sg8g.DEFAULT_SKIP_RULES, ())
        self.assertEqual(1, configuration.count('# SG8G_GENERATOR=' + sg8g.GENERATOR_VERSION))

    def test_ancienne_configuration_detectee(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            old = ('# SmallGuard 8G - Fichier généré, ne pas éditer\n'
                   '# SG8G_PROFILE=wordpress\n# SG8G_OPTIONS=data_leak,wp_xmlrpc\n')
            for path in sg8g.get_paths(folder): path.write_text(old)
            result = sg8g.config_info(folder)
            self.assertTrue(result['active'])
            self.assertTrue(result['needs_reapply'])
            self.assertEqual('', result['generator_version'])

    def test_version_actuelle_pas_de_notification(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            current = ('# SmallGuard 8G - Fichier généré, ne pas éditer\n'
                       '# SG8G_GENERATOR=' + sg8g.GENERATOR_VERSION + '\n# SG8G_PROFILE=generic\n')
            for path in sg8g.get_paths(folder): path.write_text(current)
            result = sg8g.config_info(folder)
            self.assertTrue(result['active'])
            self.assertFalse(result['needs_reapply'])
            self.assertEqual(sg8g.GENERATOR_VERSION, result['generator_version'])

    def test_ancienne_version_explicite_et_demi_config(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder/'apache2.conf_smallguard8g').write_text(
                '# SmallGuard 8G - Fichier généré\n# SG8G_GENERATOR=0.4.9\n')
            (folder/'apache2.ssl.conf_smallguard8g').write_text(
                '# SmallGuard 8G - Fichier généré\n# SG8G_GENERATOR=0.4.10\n')
            result = sg8g.config_info(folder)
            self.assertFalse(result['active'])
            self.assertTrue(result['half_config'])
            self.assertTrue(result['needs_reapply'])


class Interface(unittest.TestCase):
    def _html(self, pending, active=True, cookie_disabled=False):
        # Charge uniquement la vue, sans HestiaCP ni serveur Web.
        php = r'''<?php
        session_start(); $_SESSION['token']='recette';
        function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
        $sgEngine=['ready'=>true,'signature_count'=>122,'version'=>'1.5'];
        $sgAdmin=true; $sgVersion='0.4.13'; $sgError=''; $sgSuccess=''; $sgTab='protection';
        $sgSelected=['user'=>'admin','domain'=>'exemple.fr','active'=>__ACTIVE__,
          'needs_reapply'=>__PENDING__, 'generator_version'=>__GEN__,
          'options'=>['data_leak'], 'skip'=>[],
          'skip_rules'=>__SKIPS__, 'exceptions'=>[]];
        $sgAll=[$sgSelected]; $sgLookup=['admin/exemple.fr'=>$sgSelected];
        $sgDefaults=['data_leak'];
        $sgRecommendedSkipped=['8G-UA-003','8G-RH-001'];
        $sgOptions=['data_leak'=>'Fichiers sensibles']; $sgGroups=['URI'=>'Chemins']; $sgCatalogue=[]; $sgFilterDomain='';
        include '__VIEW__';
        '''
        php = (php.replace('__ACTIVE__', 'true' if active else 'false')
                  .replace('__PENDING__', 'true' if pending else 'false')
                  .replace('__GEN__', "'0.4.10'" if pending else "'0.4.13'")
                  .replace('__SKIPS__', "['8G-COOKIE-001']" if cookie_disabled else '[]')
                  .replace('__VIEW__', str(ROOT/'panel'/'view.php')))
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/'recette.php';file.write_text(php)
            result=subprocess.run(['php',str(file)],capture_output=True,text=True,timeout=10)
            self.assertEqual(0,result.returncode,result.stderr)
            return result.stdout

    def test_case_cookie_supprimee_du_panneau(self):
        for html in (self._html(True), self._html(False), self._html(False, cookie_disabled=True)):
            self.assertNotIn('name="skip_consent_cookie"', html)
        self.assertIn('À réenregistrer', self._html(True))
        self.assertNotIn('À réenregistrer', self._html(False))

    def test_liens_et_version(self):
        html=self._html(False)
        self.assertIn('https://www.phenixinfo.fr/',html)
        self.assertIn('https://smallguard.fr/',html)
        self.assertIn('SmallGuard 8G v0.4.13',html)


if __name__ == '__main__': unittest.main()
