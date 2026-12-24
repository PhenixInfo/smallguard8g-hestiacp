# SPDX-License-Identifier: GPL-3.0-or-later
"""Vérification des IOC spécifiques, des secrets et de la compatibilité des URL publiques."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

SRC = (Path(__file__).resolve().parents[1] / 'app/8g.rules').read_text('ascii')

class TestV048(unittest.TestCase):
    def test_present_sous_data_leak_par_defaut(self):
        config=sg8g.render(SRC, list(sg8g.DEFAULT_OPTIONS))
        for name in ('SG-LEAK','SG-BACKUP','SG-FILE-BACKUP','SG-DB-DUMP','SG-PROBE'):
            self.assertIn('SG_RULE:'+name,config)

    def test_absent_sans_option_data_leak(self):
        conf=sg8g.render(SRC, [x for x in list(sg8g.DEFAULT_OPTIONS) if x != 'data_leak'])
        for name in ('SG-LEAK','SG-BACKUP','SG-FILE-BACKUP','SG-DB-DUMP','SG-PROBE'):
            self.assertNotIn('SG_RULE:'+name,conf)

    def test_exception_par_signature_precise(self):
        conf=sg8g.render(SRC, list(sg8g.DEFAULT_OPTIONS),
                         exceptions=[{'rule':'SG-DB-DUMP','method':'GET','path':'/archive.sql'}])
        self.assertIn('SG_EX_SG_DB_DUMP',conf)

    def test_syntaxe_regles_nouvelles(self):
        conf=sg8g.render(SRC,list(sg8g.DEFAULT_OPTIONS))
        self.assertIn(r'|aws|kube|',conf)  # V0.4.46 : tout le dossier .aws
        self.assertIn(r'\.(sql(\.(gz|bz2|xz))?',conf)
        self.assertIn('SG-PROBE',conf)
        self.assertEqual(121, len(sg8g.compiled_rules(SRC)[0]))

if __name__ == '__main__': unittest.main()
