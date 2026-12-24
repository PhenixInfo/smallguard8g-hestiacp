# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.47 : journal d'Activité à l'heure du serveur, quel que soit le fuseau écrit par Apache."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

LINE = 'SG8G|{}|a.test|203.0.113.7|SG-WP-BATCH|-|-|GET|/wp-json/batch/v1|403|""|"x"\n'


class HeureDuServeur(unittest.TestCase):
    def events(self, *stamps, zone='Europe/Paris', **filters):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'blocked.log'
            log.write_text(''.join(LINE.format(s) for s in stamps))
            with patch.object(sg8g, 'log_files', return_value=[log]), patch.object(sg8g, 'server_timezone', return_value=zone), \
                    patch.object(sg8g, 'rule_names', return_value={}):
                return [e['date'] for e in sg8g.log_events(**filters)]

    def test_apache_en_utc(self):
        self.assertEqual(['2026-12-23T18:11:38+0100'], self.events('2026-12-23T17:11:38+0000'))
        self.assertEqual(['2026-07-01T19:11:38+0200'], self.events('2026-07-01T17:11:38+0000'))  # heure d'été

    def test_meme_fuseau_inchange(self):
        self.assertEqual(['2026-12-23T18:11:38+0100'], self.events('2026-12-23T18:11:38+0100'))

    def test_filtres_sur_le_jour_du_serveur(self):
        stamp = '2026-12-23T23:30:00+0000'  # déjà le 24 à Paris
        self.assertEqual(1, len(self.events(stamp, since='2026-12-24')))
        self.assertEqual([], self.events(stamp, until='2026-12-23'))

    def test_fuseau_sans_nom(self):
        self.assertEqual(1, len(self.events('2026-12-23T17:11:38+0000', zone='+01:00')))


if __name__ == '__main__':
    unittest.main()
