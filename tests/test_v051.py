# SPDX-License-Identifier: GPL-3.0-or-later
"""V0.4.11 : retrait complet de 8G-COOKIE-001 et compatibilité des anciennes données."""
import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('sg8g_v051', ROOT / 'app' / 'sg8g.py')
sg8g = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sg8g)
SRC = (ROOT / 'app' / '8g.rules').read_text('ascii')


class TestRetraitCookie(unittest.TestCase):
    def test_source_intacte_et_catalogue_sans_cookie(self):
        self.assertIn('RewriteCond %{HTTP_COOKIE}', SRC)
        catalogue, blocks = sg8g.compiled_rules(SRC)
        self.assertEqual(121, len(catalogue))
        self.assertEqual(6, len(blocks))
        self.assertNotIn('8G-COOKIE-001', [x['id'] for x in catalogue])
        self.assertNotIn('Cookie', [x['group'] for x in catalogue])

    def test_generateur_cookie_absent(self):
        conf = sg8g.render(SRC, list(sg8g.DEFAULT_OPTIONS), skipped_rules=sg8g.DEFAULT_SKIP_RULES)
        # Seule règle sur les cookies : présence de la session WordPress (SG-WP-USERS, SG-WP-BATCH), jamais leur contenu.
        # V0.4.48 : SG-HEADERS cherche aussi des injections nettes dans les cookies (texte brut, puis décodé).
        self.assertEqual(4, conf.count('HTTP_COOKIE}'))
        self.assertIn('RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]', conf)
        self.assertNotIn('SG_RULE:8G-COOKIE-001', conf)
        self.assertNotIn('SG8G_SKIP_RULES=8G-COOKIE-001', conf)
        self.assertIn('# SG8G_GENERATOR=' + sg8g.GENERATOR_VERSION, conf)

    def test_configuration_ancienne_lisible_et_sans_ancienne_signature(self):
        old_exceptions = [
            {'rule':'8G-COOKIE-001','method':'GET','path':'/ancienne'},
            {'rule':'8G-UA-002','method':'GET','path':'/health'},
        ]
        old = ('# SmallGuard 8G - Fichier généré, ne pas éditer\n'
               '# SG8G_GENERATOR=0.4.10\n'
               '# SG8G_PROFILE=wordpress\n'
               '# SG8G_SKIP=COOKIE\n'
               '# SG8G_SKIP_RULES=8G-COOKIE-001,8G-RH-001\n'
               '# SG8G_EXCEPTIONS=' + base64.urlsafe_b64encode(json.dumps(old_exceptions).encode()).decode() + '\n')
        with tempfile.TemporaryDirectory() as d:
            for path in sg8g.get_paths(Path(d)):
                path.write_text(old)
            with patch.object(sg8g, 'RULES', ROOT/'app'/'8g.rules'):
                state = sg8g.config_info(Path(d))
            self.assertTrue(state['needs_reapply'])
            self.assertNotIn('COOKIE', state['skip'])
            self.assertNotIn('8G-COOKIE-001', state['skip_rules'])
            self.assertEqual([old_exceptions[1]], state['exceptions'])
            conf = sg8g.render(SRC,list(sg8g.DEFAULT_OPTIONS),
                               state['skip'],state['skip_rules'],state['exceptions'])
            self.assertNotIn('SG_RULE:8G-COOKIE-001', conf)
            self.assertIn('SG_EX_8G_UA_002', conf)

    def test_reactivation_explicite_impossible(self):
        with self.assertRaises(ValueError):
            sg8g.render(SRC,list(sg8g.DEFAULT_OPTIONS),
                        exceptions=[{'rule':'8G-COOKIE-001','method':'GET','path':'/x'}])
        # Anciennes exclusions explicites acceptées, mais non générées.
        conf = sg8g.render(SRC,list(sg8g.DEFAULT_OPTIONS),
                           skipped_rules=['8G-COOKIE-001'])
        self.assertNotIn('8G-COOKIE-001', conf)

    def test_panneau_sans_bouton_cookie(self):
        php = (ROOT/'panel'/'index.php').read_text()
        view = (ROOT/'panel'/'view.php').read_text()
        self.assertNotIn('skip_consent_cookie', php+view)
        self.assertNotIn("'COOKIE' => 'Cookies'", php)
        self.assertIn('$sgRecommendedSkipped = [\'8G-UA-003\', \'8G-RH-001\', \'8G-QS-019\', \'8G-QS-039\']', php)

    def test_ancienne_signature_reconnue_dans_les_logs(self):
        self.assertIn('8G-COOKIE-001', sg8g.LEGACY_RULE_NAMES)
        self.assertIn('faux positifs', sg8g.LEGACY_RULE_NAMES['8G-COOKIE-001'])


if __name__ == '__main__':
    unittest.main()
