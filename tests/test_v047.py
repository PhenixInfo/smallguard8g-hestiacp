# SPDX-License-Identifier: GPL-3.0-or-later
"""Non-régression V0.4.7 : journaux, métadonnées et installation sûre."""
import gzip
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g


class TestJournalOptimise(unittest.TestCase):
    def test_parcours_inverse_lignes_et_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'blocked.log'
            # Une ligne dépasse le bloc de 64 Kio : aucune troncature autorisée.
            lignes = ['première ligne', 'x' * 90_000, 'échec de connexion', 'fin']
            path.write_text('\n'.join(lignes) + '\n', encoding='utf-8')
            self.assertEqual(list(reversed(lignes)), list(sg8g.iter_recent_lines(path)))
            self.assertEqual(['fin', 'échec de connexion'], list(sg8g.iter_recent_lines(path, 2)))

    def test_derniere_ligne_sans_saut(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'blocked.log'
            path.write_text('un\ndeux\ntrois', encoding='utf-8')
            self.assertEqual(['trois', 'deux', 'un'], list(sg8g.iter_recent_lines(path)))

    def test_archives_gzip_compatibles(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'blocked.log.1.gz'
            with gzip.open(path, 'wt', encoding='utf-8') as stream:
                stream.write('a\nb\nc\n')
            self.assertEqual(['c\n', 'b\n'], list(sg8g.iter_recent_lines(path, 2)))

    def test_filtrage_logs_et_ordre_recents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'blocked.log'
            with path.open('w', encoding='utf-8') as stream:
                for n in range(2100):
                    stream.write(f'SG8G|2026-11-23T08:27:26+0000|domaine.fr|198.51.100.42|SG-LEAK|-|-|GET|/.env{n}|403\n')
            with patch.object(sg8g, 'LOG', path), patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules'):
                actual = sg8g.log_events(domain='domaine.fr', rule='SG-LEAK', limit=3)
                self.assertEqual(['/.env2099', '/.env2098', '/.env2097'], [x['url'] for x in actual])
                self.assertEqual(1, len(sg8g.log_events(url='/.env2099')))


class TestRobustesseConfiguration(unittest.TestCase):
    def test_exception_base64_corrompue_sans_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            content = ('# SmallGuard 8G - Fichier généré, ne pas éditer\n'
                       '# SG8G_PROFILE=generic\n# SG8G_EXCEPTIONS=abc\n')
            for config in sg8g.get_paths(folder):
                config.write_text(content, encoding='utf-8')
            with patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules'):
                result = sg8g.config_info(folder)
            self.assertTrue(result['active'])
            self.assertEqual([], result['exceptions'])

    def test_installateur_refuse_fichier_inconnu(self):
        content = (ROOT / 'install.sh').read_text(encoding='utf-8')
        self.assertIn('Fichier préexistant non identifié', content)
        self.assertIn('publish "$VERSION_FILE" "$MARKER" 0600', content)
        self.assertIn('Marqueur SmallGuard invalide', content)


class TestSimpliciteCode(unittest.TestCase):
    def test_une_seule_chargement_du_catalogue(self):
        # V0.4.32 : domaines, catalogue et état du moteur arrivent par un seul appel « panel ».
        interface = (ROOT / 'panel/index.php').read_text(encoding='utf-8')
        self.assertEqual(1, interface.count("sg8gJson(['panel'])"))
        self.assertEqual(0, interface.count("sg8gJson(['catalogue'])"))
        self.assertEqual(0, interface.count("sg8gJson(['status'])"))

    def test_pas_de_fonction_sections_superflue(self):
        source = (ROOT / 'app/sg8g.py').read_text(encoding='utf-8')
        self.assertNotIn('def sections(', source)


if __name__ == '__main__':
    unittest.main()
