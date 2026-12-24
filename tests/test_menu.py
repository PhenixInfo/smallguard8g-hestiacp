# SPDX-License-Identifier: GPL-3.0-or-later
"""Contrôles du menu Plugins ; aucun accès nécessaire au panneau HestiaCP."""
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / 'panel'


class TestMenu(unittest.TestCase):
    def php_include(self, user, root, role, look):
        if not shutil.which('php'):
            self.skipTest('PHP CLI absent')
        code = ('$_SESSION = ["user"=>"%s", "ROOT_USER"=>"%s",'
                '"userContext"=>"%s", "look"=>"%s"]; include "%s";') % (
                    user, root, role, look, (PANEL / 'menu.php').as_posix())
        result = subprocess.run(['php', '-r', code], capture_output=True, text=True, check=True)
        return result.stdout

    def test_admin_seul(self):
        self.assertIn('/plugins/smallguard8g/menu.js', self.php_include('admin', 'admin', 'admin', ''))
        self.assertEqual('', self.php_include('client', 'admin', 'user', ''))
        self.assertEqual('', self.php_include('admin', 'admin', 'admin', 'client'))
        self.assertEqual('', self.php_include('client', 'admin', 'admin', ''))

    def test_menu_partage_de_noise(self):
        code = (PANEL / 'menu.js').read_text(encoding='utf-8')
        self.assertIn('hestia-addons-menu', code)
        self.assertIn('hestia-addons-list', code)
        self.assertIn('smallguard8g', code)
        self.assertIn('/plugins/smallguard8g/', code)
        self.assertIn('createElement', code)

    def test_installeur_lie_menu(self):
        install = (ROOT / 'install.sh').read_text(encoding='utf-8')
        self.assertIn('/web/js/custom_scripts/smallguard8g.php', install)
        self.assertIn('/web/plugins/smallguard8g', install)
        self.assertNotIn('preload', install)
        self.assertNotIn('curl -', install)
        self.assertNotIn('wget', install)

    def test_interface_antixss_csrf(self):
        php = (PANEL / 'index.php').read_text(encoding='utf-8')
        html = (PANEL / 'view.php').read_text(encoding='utf-8')
        self.assertIn('verify_csrf($_POST)', php)
        self.assertIn('hash_equals', php)
        self.assertIn('escapeshellarg', php)
        self.assertIn('htmlspecialchars', php)
        self.assertIn('sg8gEscape($event', html)


if __name__ == '__main__':
    unittest.main()
