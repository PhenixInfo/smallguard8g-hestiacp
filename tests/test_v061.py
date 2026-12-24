# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.21 : profils supprimés (option « cms » unique) et listes issues de SmallGuard Lite."""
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


def pattern(conf, ident):
    """Expression de la règle SmallGuard « ident » dans une configuration générée."""
    before = conf.split('\nRewriteRule ^ - [F,L,E=SG_RULE:' + ident + ',E=SG_MATCH:%0]')[0]
    line = before.rsplit('\n', 1)[-1]
    return re.match(r'RewriteCond %\{[A-Z_]+\} (.*) \[NC\]$', line).group(1)


class ReglagesUniques(unittest.TestCase):
    def test_plus_de_profil(self):
        self.assertFalse(hasattr(sg8g, 'PROFILES'))
        conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS), skipped_rules=sg8g.DEFAULT_SKIP_RULES)
        self.assertNotIn('SG8G_PROFILE', conf)
        for ident in ('SG-WP-XMLRPC', 'SG-WP-AUTHOR', 'SG-WP-UPLOAD', 'SG-WP-PRIVATE', 'SG-WP-INSTALL',
                      'SG-PS-UPLOAD', 'SG-PS-PRIVATE'):
            self.assertIn('E=SG_RULE:' + ident + ',E=SG_MATCH:%0]', conf)
        self.assertNotIn('SG-WP-CORE-PHP', conf)  # wp_internal_php reste facultative

    def test_cli_sans_profil(self):
        out = subprocess.run([sys.executable, '-I', str(ROOT / 'app' / 'sg8g.py'), 'enable', '--help'],
                             capture_output=True, text=True)
        self.assertNotIn('--profile', out.stdout)
        self.assertIn('cms', out.stdout)

    def test_migration_ancienne_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            for options, expected in (('data_leak,wp_author,wp_xmlrpc', ['data_leak', 'cms']),
                                      ('data_leak,ps_private', ['data_leak', 'cms']),
                                      ('data_leak,sg_core', ['data_leak', 'sg_core'])):
                for path in sg8g.get_paths(Path(tmp)):
                    path.write_text('# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_GENERATOR=0.4.20\n'
                                    '# SG8G_PROFILE=wordpress\n# SG8G_OPTIONS=' + options + '\n')
                info = sg8g.config_info(Path(tmp))
                self.assertEqual(expected, info['options'], options)
                self.assertTrue(info['needs_reapply'])
                self.assertNotIn('profile', info)

    def test_panneau_sans_profil(self):
        for name in ('index.php', 'view.php'):
            text = (ROOT / 'panel' / name).read_text(encoding='utf-8')
            self.assertNotIn('sgProfiles', text)
            self.assertNotIn("name=\"profile\"", text)
        self.assertNotIn('data-sgw-profile', (ROOT / 'panel' / 'ui.js').read_text(encoding='utf-8'))


class ListesLite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS))

    def test_robots_de_reconnaissance(self):
        scanner = pattern(self.conf, 'SG-SCANNER').replace('\\ ', ' ')
        for ua in ('CensysInspect/1.1', 'Mozilla/5.0 zgrab/0.x',
                   'Mozilla/5.0 (compatible; InternetMeasurement/1.0; +https://internet-measurement.com/)',
                   'Mozilla/5.0 (l9scan/2.0.; +https://leakix.net)', 'Mozilla/5.0 Chrome/120 CriminalIP/1.0',
                   'masscan/1.3', 'BinaryEdge', 'Expanse, a Palo Alto Networks company, searches across the global IPv4 space'):
            self.assertRegex(ua.lower(), scanner.lower(), ua)
        for ua in ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
                   'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148 Safari/604.1',
                   'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'):
            self.assertNotRegex(ua.lower(), scanner.lower(), ua)

    def test_cles_privees(self):
        leak = pattern(self.conf, 'SG-LEAK')
        for uri in ('/id_rsa', '/.ssh/id_ed25519', '/backup/id_ecdsa.pub', '/putty.ppk', '/cert.p12', '/client.pfx', '/coffre.kdbx'):
            self.assertRegex(uri, '(?i)' + leak, uri)
        for uri in ('/certificat.pem', '/presentation.key', '/index.php', '/rsa.html'):
            self.assertNotRegex(uri, '(?i)' + leak, uri)


if __name__ == '__main__':
    unittest.main()
