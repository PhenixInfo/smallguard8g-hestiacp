# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.44 : source de chaque ban, lue dans la base Fail2ban."""
import json
import shutil
import sqlite3
import unittest

import test_v067
from test_v076 import Bannissements

sg8g, NOW = test_v067.sg8g, test_v067.NOW


def data(*matches):
    return json.dumps({'matches': list(matches), 'failures': len(matches)})


APACHE = '203.0.113.7 - - [22/Dec/2026:17:30:01 +0100] "GET {} HTTP/1.1" 403 199 "-" "-"'
BAN = '2026-12-22 17:29:29,422 fail2ban.actions        [21]: NOTICE  [{}] Ban 203.0.113.7'


class Source(unittest.TestCase):
    def test_causes(self):
        source = sg8g.ban_source(data(*[BAN.format('apache-abuse')] * 4, BAN.format('sshd')))
        self.assertEqual({'apache-abuse': 4, 'sshd': 1}, source['jails'])
        source = sg8g.ban_source(data(APACHE.format('/s.php?token=secret'), APACHE.format('/s.php'), APACHE.format('/0.php')))
        self.assertEqual('GET /s.php et 1 autre', source['text'])  # paramètres jamais repris
        guard = 'SG8G|2026-12-22T17:30:01+0100|a.test|203.0.113.7|SG-LEAK|-|-|GET|/.env|403|"x"|"y"'
        self.assertEqual('SmallGuard SG-LEAK', sg8g.ban_source(data(guard, guard))['text'])
        self.assertEqual('Connexion SSH refusée', sg8g.ban_source(data(['Dec 22 ', '17:30:01', ' h sshd[1]: Failed password for root from 1.2.3.4']))['text'])

    def test_donnees_illisibles(self):
        for value in (None, '', '{', '[]', b'\xff\xfe', '{"matches": "x"}', '{"matches": [null, 3, {}]}', 12):
            self.assertEqual({'jails': {}, 'text': ''}, sg8g.ban_source(value), value)


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Colonne(Bannissements):
    def setUp(self):
        super().setUp()
        db = sqlite3.connect(sg8g.FAIL2BAN_DB)
        db.execute("UPDATE bips SET data=? WHERE ip='203.0.113.7' AND jail='apache-abuse'", (data(APACHE.format('/<b>x</b>.php')),))
        db.execute("INSERT INTO bips VALUES ('203.0.113.7','recidive',?,777600,1,?)", (NOW - 60, data(*[BAN.format('apache-abuse')] * 5)))
        db.commit()
        db.close()

    def test_recidive_expliquee(self):
        row = next(r for r in sg8g.bans_overview(24, now=NOW)['current'] if r['ip'] == '203.0.113.7')
        self.assertEqual(({'apache-abuse': 5}, 'GET /<b>x</b>.php'), (row['source']['jails'], row['source']['text']))
        html = self.render()
        self.assertIn('<th>Source</th>', html)
        self.assertIn('Après apache-abuse ×5 · GET /&lt;b&gt;x&lt;/b&gt;.php', html)
        self.assertNotIn('<b>x</b>', html)


del Bannissements


if __name__ == '__main__':
    unittest.main()
