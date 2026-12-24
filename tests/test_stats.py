# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthèse des blocages (commande stats) : fenêtre, agrégats et rotations."""
from datetime import datetime, timedelta, timezone
import gzip
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

NOW = datetime(2026, 11, 23, 14, 0, 0, tzinfo=timezone.utc)


def line(minutes_ago, domain='a.test', ip='203.0.113.5', rule='8G-URI-056', method='GET', url='/.env'):
    when = (NOW - timedelta(minutes=minutes_ago)).strftime('%Y-%m-%dT%H:%M:%S%z')
    return f'SG8G|{when}|{domain}|{ip}|{rule}|-|-|{method}|{url}|403\n'


class Stats(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / 'blocked.log'
        # Catalogue du paquet : les tests ne dépendent pas d'une installation sur la machine.
        self.patches = [patch.object(sg8g, 'LOG', self.log),
                        patch.object(sg8g, 'RULES', Path(__file__).resolve().parents[1] / 'app' / '8g.rules')]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.tmp.cleanup()

    def test_journal_absent(self):
        s = sg8g.log_stats(24, NOW)
        self.assertEqual(0, s['total'])
        self.assertEqual([0] * 24, s['hourly'])
        self.assertEqual([], s['top'])

    def test_agregats_et_fenetre(self):
        # Ordre chronologique, comme Apache l'écrit : ancien en premier.
        rows = [line(60 * 30, domain='vieux.test'),            # hors fenêtre
                line(60 * 23 + 30, rule='SG-LEAK', url='/composer.json'),
                line(90, domain='b.test', ip='198.51.100.7'),
                line(5), line(1, method='POST', rule='SG-WP-XMLRPC', url='/xmlrpc.php'),
                'ligne invalide\n']
        self.log.write_text(''.join(rows))
        s = sg8g.log_stats(24, NOW)
        self.assertEqual(4, s['total'])
        self.assertEqual(2, s['unique_ips'])
        self.assertEqual({'a.test': 3, 'b.test': 1}, s['domains'])
        self.assertNotIn('vieux.test', s['domains'])
        self.assertEqual(4, sum(s['hourly']))
        self.assertEqual(2, s['hourly'][-1])      # dernière heure : 5 et 1 minutes
        self.assertEqual(1, s['hourly'][0])       # première heure de la fenêtre
        self.assertEqual('8G-URI-056', s['top'][0]['id'])
        self.assertEqual(2, s['top'][0]['count'])
        self.assertTrue(s['top'][0]['name'])

    def test_rotation_compressee_lue(self):
        old = self.log.with_name('blocked.log.2.gz')
        with gzip.open(old, 'wt') as f:
            f.write(line(600, domain='gz.test'))
        self.log.write_text(line(3))
        import os
        os.utime(old, (1, 1))
        s = sg8g.log_stats(24, NOW)
        self.assertEqual({'a.test': 1, 'gz.test': 1}, s['domains'])

    def test_fuseau_apache_et_plafond(self):
        # Fuseau +0100 (format Apache) et lecture bornée signalée.
        when = (NOW - timedelta(minutes=30)).astimezone(timezone(timedelta(hours=1))).strftime('%Y-%m-%dT%H:%M:%S%z')
        self.log.write_text(f'SG8G|{when}|a.test|203.0.113.5|SG-LEAK|-|-|GET|/.env|403\n' * 5)
        with patch.object(sg8g, 'STATS_MAX_LINES', 3):
            s = sg8g.log_stats(24, NOW)
        self.assertEqual(3, s['total'])
        self.assertTrue(s['capped'])
        self.assertFalse(sg8g.log_stats(24, NOW)['capped'])
        self.assertEqual(5, sg8g.log_stats(24, NOW)['total'])

    def test_fenetre_bornee(self):
        for bad in (0, 169, '24'):
            with self.assertRaises(ValueError):
                sg8g.log_stats(bad, NOW)

    def test_lien_symbolique_refuse(self):
        target = Path(self.tmp.name) / 'ailleurs.log'
        target.write_text(line(1))
        self.log.symlink_to(target)
        with self.assertRaises(RuntimeError):
            sg8g.log_stats(24, NOW)


if __name__ == '__main__':
    unittest.main()
