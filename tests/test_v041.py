# SPDX-License-Identifier: GPL-3.0-or-later
"""Protection WordPress optionnelle tirée des recommandations officielles, sans bloquer le trafic courant."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

SRC = (Path(__file__).resolve().parents[1]/'app/8g.rules').read_text(encoding='ascii')

class TestWordPressInternals(unittest.TestCase):
    def test_desactive_par_defaut(self):
        self.assertNotIn('wp_internal_php', list(sg8g.DEFAULT_OPTIONS))
        conf = sg8g.render(SRC, list(sg8g.DEFAULT_OPTIONS))
        self.assertNotIn('SG-WP-CORE-PHP', conf)
        self.assertNotIn('SG-WP-THEME-COMPAT', conf)

    def test_option_ajoute_quatre_signatures_identifiables(self):
        options = list(sg8g.DEFAULT_OPTIONS) + ['wp_internal_php']
        conf = sg8g.render(SRC, options)
        for rule in ('SG-WP-ADMIN-INCLUDES','SG-WP-CORE-PHP','SG-WP-TINYMCE-PHP','SG-WP-THEME-COMPAT'):
            self.assertIn('SG_RULE:' + rule, conf)
        self.assertIn('wp_internal_php', conf)

    def test_anciennes_options_cms_refusees(self):
        for option in sorted(sg8g.LEGACY_CMS_OPTIONS):
            with self.subTest(option=option):
                with self.assertRaises(ValueError):
                    sg8g.render(SRC, [option])

    def test_exception_ciblee_supportee(self):
        opts=list(sg8g.DEFAULT_OPTIONS)+['wp_internal_php']
        conf=sg8g.render(SRC, opts, exceptions=[{'rule':'SG-WP-CORE-PHP','method':'GET','path':'/wp-includes/ms-files.php'}])
        self.assertIn('SG_EX_SG_WP_CORE_PHP', conf)
        self.assertIn('^/wp\\-includes/ms\\-files\\.php$', conf)

if __name__ == '__main__': unittest.main()
