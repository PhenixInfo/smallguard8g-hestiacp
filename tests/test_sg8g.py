# SPDX-License-Identifier: GPL-3.0-or-later
"""Vérification des règles 8G officielles embarquées et de leur compilation Apache."""
import sys
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / 'app'
sys.path.insert(0, str(APP))
import sg8g

FAKE = '''# 8G FIREWALL v1.5 20250927
# https://perishablepress.com/8g-firewall/
# 8G:[CORE]
RewriteEngine On
RewriteBase /
# 8G:[QUERY STRING]
<IfModule mod_rewrite.c>
RewriteCond %{QUERY_STRING} (x|y) [NC,OR]
RewriteCond %{QUERY_STRING} foo [NC]
RewriteRule .* - [F]
</IfModule>
# 8G:[REQUEST URI]
RewriteCond %{REQUEST_URI} evil [NC]
RewriteRule .* - [F]
# 8G:[USER AGENT]
RewriteCond %{HTTP_USER_AGENT} bot [NC]
RewriteRule .* - [F]
''' + ('# padding\n' * 100)


class TestSG(unittest.TestCase):
    def test_embedded_source_sha256(self):
        with unittest.mock.patch.object(sg8g, 'RULES', APP / '8g.rules'):
            source = sg8g.load_rules()
        self.assertIn('8G FIREWALL v1.5 20250927', source)
        rules, blocks = sg8g.compiled_rules(source)
        self.assertEqual(121, len(rules))
        self.assertEqual(6, len(blocks))
        self.assertEqual(121, len(set(x['id'] for x in rules)))
        self.assertEqual(43, len([x for x in rules if x['group'] == 'QS']))
        self.assertEqual(58, len([x for x in rules if x['group'] == 'URI']))

    def test_source_modifiee_refusee(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            changed = Path(td) / '8g.rules'
            changed.write_bytes((APP / '8g.rules').read_bytes() + b'\n# inject\n')
            with unittest.mock.patch.object(sg8g, 'RULES', changed):
                with self.assertRaisesRegex(RuntimeError, 'Intégrité'):
                    sg8g.load_rules()

    def test_signatures_individuelles(self):
        catalogue, blocks = sg8g.compiled_rules(FAKE)
        self.assertEqual(4, len(catalogue))
        self.assertEqual(['8G-QS-001','8G-QS-002','8G-URI-001','8G-UA-001'], [r['id'] for r in catalogue])
        self.assertIn('SG_RULE:8G-QS-001', blocks[0])
        self.assertIn('SG_RULE:8G-QS-002', blocks[0])
        self.assertNotIn('[NC,OR]', blocks[0])
        self.assertIn('RewriteCond %{QUERY_STRING} (x|y) [NC]', blocks[0])

    def test_groupes_et_cms(self):
        sg8g.validate_rules(FAKE)
        rendered = sg8g.render(FAKE, list(sg8g.DEFAULT_OPTIONS))
        self.assertIn('SG_RULE:8G-QS-001', rendered)
        self.assertIn('SG_RULE:SG-WP-XMLRPC', rendered)
        self.assertIn('SG_RULE:SG-WP-AUTHOR', rendered)
        self.assertNotIn('RewriteBase /', rendered)
        self.assertNotIn('%{QUERY_STRING}i', rendered)  # Ne conserve pas la query string.
        self.assertIn('SG_RULE:SG-PS-PRIVATE', rendered)
        sans_ua = sg8g.render(FAKE, [o for o in sg8g.DEFAULT_OPTIONS if o != 'cms'], ['UA'])
        self.assertNotIn('SG-WP-XMLRPC', sans_ua)
        self.assertNotIn('SG_RULE:8G-UA-001', sans_ua)
        self.assertIn('SG_RULE:8G-QS-001', sans_ua)

    def test_validation(self):
        with self.assertRaises(ValueError):
            sg8g.validate_rules('invalid')
        with self.assertRaises(ValueError):
            sg8g.render(FAKE, ['wp_xmlrpc'])


if __name__ == '__main__':
    unittest.main()
