# SPDX-License-Identifier: GPL-3.0-or-later
"""Contrôles unitaires : aucune écriture sur HestiaCP depuis ces tests."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'app'))
import sg8g
from test_sg8g import FAKE


class TestSecurity(unittest.TestCase):
    def test_ancienne_option_refusee(self):
        with self.assertRaises(ValueError):
            sg8g.render(FAKE, ['wp_xmlrpc'])

    def test_regles_with_ids(self):
        conf = sg8g.render(FAKE, list(sg8g.DEFAULT_OPTIONS))
        self.assertIn('SG_RULE:8G-QS', conf)
        self.assertIn('SG_RULE:SG-WP-AUTHOR', conf)
        self.assertNotIn('RewriteBase /', conf)
        self.assertNotIn('%{QUERY_STRING}i', conf)

    def test_validators(self):
        self.assertIsNone(sg8g.DOMAIN_RE.fullmatch('../etc/passwd'))
        self.assertIsNone(sg8g.USER_RE.fullmatch('admin; rm -rf'))
        self.assertIsNone(sg8g.DOMAIN_RE.fullmatch('domaine.fr\nInclude /tmp/foo'))

    def test_logs_filtres_et_dates(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'blocked.log'
            path.write_text(
                'SG8G|2026-11-19T13:01:11+0100|exemple.fr|192.0.2.1|8G-QS-001|GET|/|403\n'
                'SG8G|2026-11-20T13:03:12+0100|boutique.fr|192.0.2.2|SG-LEAK|GET|/.env|403\n'
                'SG8G|2026-11-20T13:04:11+0100|exemple.fr|192.0.2.3|SG-WP-AUTHOR|GET|/|403\n',
                encoding='utf-8',
            )
            with patch.object(sg8g, 'LOG', path), patch.object(sg8g, 'RULES', Path(__file__).resolve().parent.parent / 'app/8g.rules'):
                events = sg8g.log_events('exemple.fr', since='2026-11-20')
                self.assertEqual(1, len(events))
                self.assertEqual('SG-WP-AUTHOR', events[0]['regle'])
                with self.assertRaises(ValueError):
                    sg8g.log_events('exemple.fr\n')
                with self.assertRaises(ValueError):
                    sg8g.log_events(since='2026/11/20')

    def test_journal_robuste_barres_et_lignes_invalides(self):
        self.assertIsNone(sg8g.decode_log_line('fichier mal formé\n'))
        self.assertIsNone(sg8g.decode_log_line('SG8G|date|domaine|ip|regle|GET|chemin\n'))
        row = sg8g.decode_log_line('SG8G|2026-11-20T13:01:01+0100|test.fr|192.0.2.9|8G-URI-001|GET|/a|b|403\n')
        self.assertEqual('/a|b', row[6])
        self.assertEqual('403', row[7])

    def test_identification_apres_erreur_apache_personnalisee(self):
        line = ('SG8G|2026-11-23T08:11:58+0000|example.fr|192.0.2.1|'
                '-|8G-URI-048|-|GET|/wp-content/uploads/test.php|403')
        row = sg8g.decode_log_line(line)
        self.assertEqual('8G-URI-048', row[4])
        self.assertEqual('/wp-content/uploads/test.php', row[6])
        self.assertEqual('403', row[7])

    def test_identification_deux_redirections_internes(self):
        line = ('SG8G|2026-11-23T08:11:58+0000|example.fr|192.0.2.1|'
                '-|-|SG-WP-XMLRPC|POST|/xmlrpc.php|403')
        self.assertEqual('SG-WP-XMLRPC', sg8g.decode_log_line(line)[4])

    def test_ancien_log_indisponible_ne_devient_pas_signature(self):
        line = 'SG8G|2026-11-23T08:11:58+0000|example.fr|192.0.2.1|-|GET|/old|403'
        self.assertEqual('-', sg8g.decode_log_line(line)[4])

    def test_url_avec_barre_et_methode_inhabituelle(self):
        line = ('SG8G|2026-11-23T08:11:58+0000|example.fr|192.0.2.1|'
                '8G-METHOD-001|-|-|PROPFIND|/file|part|403')
        row = sg8g.decode_log_line(line)
        self.assertEqual('8G-METHOD-001', row[4])
        self.assertEqual('PROPFIND', row[5])
        self.assertEqual('/file|part', row[6])

    def test_status_from_generated_files(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            for filename in ('apache2.conf_smallguard8g', 'apache2.ssl.conf_smallguard8g'):
                (folder / filename).write_text(
                    '# SmallGuard 8G - Fichier généré, ne pas éditer\n'
                    '# SG8G_PROFILE=wordpress\n'
                    '# SG8G_OPTIONS=data_leak,wp_internal_php,wp_xmlrpc\n'
                    '# SG8G_SKIP=UA\n', encoding='utf-8')
            data = sg8g.config_info(folder)
            self.assertTrue(data['active'])
            # Ancienne configuration à profil : options CMS regroupées dans « cms ».
            self.assertNotIn('profile', data)
            self.assertEqual(['data_leak', 'wp_internal_php', 'cms'], data['options'])
            self.assertEqual(['UA'], data['skip'])


if __name__ == '__main__':
    unittest.main()
