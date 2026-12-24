# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests de la recherche par chemin et du Data Leak par défaut."""
import gzip
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

SOURCE = Path(__file__).resolve().parents[1] / 'app/8g.rules'


class TestV043(unittest.TestCase):
    def test_nom_8g_uri_048_precis(self):
        rules = sg8g.compiled_rules(SOURCE.read_text(encoding='utf-8'))[0]
        item = next(r for r in rules if r['id'] == '8G-URI-048')
        self.assertEqual('Accès à un script PHP ciblé par 8G', item['name'])

    def test_data_leak_actif_par_defaut(self):
        rules = SOURCE.read_text(encoding='utf-8')
        self.assertIn('data_leak', sg8g.DEFAULT_OPTIONS)
        config = sg8g.render(rules, list(sg8g.DEFAULT_OPTIONS))
        self.assertIn('SG_RULE:SG-LEAK', config)
        self.assertIn('SG_RULE:SG-BACKUP', config)
        self.assertIn(r'\.env(\.[^/]+)?$', config)

    def test_recherche_url_partielle_cas_indifferent_et_filtre_combine(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'blocked.log'
            target.write_text(
                'SG8G|2026-11-23T08:18:38+0000|test.fr|192.0.2.1|-|SG-LEAK|-|GET|/.env|403\n'
                'SG8G|2026-11-23T08:18:39+0000|test.fr|192.0.2.2|-|SG-WP-UPLOAD|-|GET|/wp-content/uploads/TEST.PHP|403\n'
                'SG8G|2026-11-23T08:18:40+0000|autre.fr|192.0.2.2|-|SG-WP-UPLOAD|-|GET|/wp-content/uploads/test.php|403\n', encoding='utf-8'
            )
            with patch.object(sg8g, 'LOG', target), patch.object(sg8g, 'RULES', SOURCE):
                rows = sg8g.log_events(url='uploads/test.php')
                self.assertEqual(2, len(rows))
                self.assertTrue(all('/wp-content/uploads/' in row['url'] for row in rows))
                rows = sg8g.log_events(domain='test.fr', url='UPLOADS/test.php', ip='192.0.2.2', rule='SG-WP-UPLOAD')
                self.assertEqual(1, len(rows))
                self.assertEqual('/wp-content/uploads/TEST.PHP', rows[0]['url'])
                self.assertEqual('SG-LEAK', sg8g.log_events(url='.env')[0]['regle'])

    def test_recherche_url_sans_injection_regex_ou_parametres(self):
        for value in ['/test?a=1', '.*', '/.env\nRewriteRule', '../a&b', 'https://x/?secret=1', 'a'*161, '/', '\x00']:
            if value == '/':
                # Les sous-chaînes et points sont des caractères littéraux, jamais des regex.
                self.assertEqual(value, sg8g.validate_url_filter(value))
                continue
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    sg8g.validate_url_filter(value)
        self.assertIsNone(sg8g.validate_url_filter(None))
        self.assertIsNone(sg8g.validate_url_filter(''))

    def test_recherche_journaux_rotatifs(self):
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / 'blocked.log'
            file.write_text('SG8G|2026-11-23T08:18:38+0000|test.fr|192.0.2.1|-|SG-LEAK|-|GET|/.env|403\n')
            with gzip.open(str(file)+'.1.gz', 'wt', encoding='utf-8') as gz:
                gz.write('SG8G|2026-11-22T08:18:38+0000|test.fr|192.0.2.1|-|SG-LEAK|-|GET|/private/.env.local|403\n')
            with patch.object(sg8g, 'LOG', file), patch.object(sg8g, 'RULES', SOURCE):
                self.assertEqual(2,len(sg8g.log_events(url='.env')))


if __name__ == '__main__':
    unittest.main()
