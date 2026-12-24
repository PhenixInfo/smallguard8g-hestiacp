# SPDX-License-Identifier: GPL-3.0-or-later
"""Test du retour arrière Apache sans accès à un vrai serveur HestiaCP."""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

APP = Path(__file__).resolve().parents[1] / 'app'


class TestRollback(unittest.TestCase):
    def make_conf(self, folder):
        (folder/'apache2.conf').write_text('IncludeOptional /home/demo/conf/web/demo.fr/apache2.conf_*\n')
        (folder/'apache2.ssl.conf').write_text('IncludeOptional /home/demo/conf/web/demo.fr/apache2.ssl.conf_*\n')
        return [folder/'apache2.conf_smallguard8g',folder/'apache2.ssl.conf_smallguard8g']

    def test_configtest_failed_leaves_no_files(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td); paths=self.make_conf(folder)
            def fail_first(args):
                return SimpleNamespace(returncode=1,stderr='Syntax Error',stdout='')
            with patch.object(sg8g,'root_required'),patch.object(sg8g,'assert_domain',return_value=folder),\
                 patch.object(sg8g,'RULES',APP/'8g.rules'),patch.object(sg8g,'install_logs'),patch.object(sg8g,'run',side_effect=fail_first):
                with self.assertRaisesRegex(RuntimeError,'Validation Apache'):
                    sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS),False)
            self.assertTrue(all(not p.exists() for p in paths))

    def test_activation_puis_repli_original(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td); paths=self.make_conf(folder)
            old='# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_PROFILE=generic\n'
            paths[0].write_text(old)
            paths[1].write_text(old)
            def fail_first(args):
                return SimpleNamespace(returncode=1,stderr='Apache refusé',stdout='')
            with patch.object(sg8g,'root_required'),patch.object(sg8g,'assert_domain',return_value=folder),\
                 patch.object(sg8g,'RULES',APP/'8g.rules'),patch.object(sg8g,'install_logs'),patch.object(sg8g,'run',side_effect=fail_first):
                with self.assertRaises(RuntimeError):
                    sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS),False)
            self.assertEqual(old,paths[0].read_text())
            self.assertEqual(old,paths[1].read_text())

    def test_refuse_ssl_sans_inclusion(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td); paths=self.make_conf(folder)
            (folder/'apache2.ssl.conf').write_text('ServerName demo.fr\n')
            with patch.object(sg8g,'root_required'),patch.object(sg8g,'assert_domain',return_value=folder):
                with self.assertRaisesRegex(RuntimeError,'protection HTTPS impossible'):
                    sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS),False)
            self.assertTrue(all(not p.exists() for p in paths))


if __name__=='__main__': unittest.main()
