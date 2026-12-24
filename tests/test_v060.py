# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.20 : couverture élargie (wrappers encodés, SSRF, remontée simple, dossiers d'éditeur)
et 8G-QS-019 désactivée par défaut (faux positifs « ... » et jetons base64 « /// »)."""
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg8g

PATTERNS = dict(sg8g.SG_INJECTIONS)


def unescape(query):
    """unescape() d'Apache : décode tout sauf %2F."""
    return re.sub(r'%(?!2[fF])([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), query)


def hit(ident, query):
    pattern = sg8g.SG_WRAPPERS if ident == 'SG-WRAPPER' else PATTERNS[ident]
    return bool(re.search(sg8g.slash_or_2f(pattern), unescape(query), re.I))


class Defauts(unittest.TestCase):
    def test_qs019_desactivee_partout(self):
        self.assertIn('8G-QS-019', sg8g.DEFAULT_SKIP_RULES)
        index = (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8')
        self.assertIn("'8G-QS-019', '8G-QS-039'];", index)

    def test_seuil_0420(self):
        with tempfile.TemporaryDirectory() as tmp:
            for version, expected in [('0.4.19', True), ('0.4.27', True), ('0.4.31', True), ('0.4.47', True), ('0.4.48', False)]:
                for path in sg8g.get_paths(Path(tmp)):
                    path.write_text('# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_GENERATOR=' + version + '\n')
                self.assertEqual(expected, sg8g.config_info(Path(tmp))['needs_reapply'], version)


class Couverture(unittest.TestCase):
    def test_remontee_simple(self):
        for q in ('f=../config.php', 'f=..%2Fconfig.php', 'f=%2e%2e%2fconfig', 'f=..%5Cboot.ini', 'f=..%2F..%2Fetc'):
            self.assertTrue(hit('SG-LFI', q), q)

    def test_wrappers_encodes(self):
        for q in ('p=php://filter/resource=index', 'p=php%3A%2F%2Finput', 'p=data%3A%2F%2Ftext%2Fplain%3Bbase64%2CPD9w',
                  'p=%70%68%70%3a%2f%2ffilter'):
            self.assertTrue(hit('SG-WRAPPER', q), q)

    def test_ssrf(self):
        for q in ('u=http://0x7f000001/', 'u=http%3A%2F%2F0x7f000001%2F', 'u=http://2130706433/',
                  'u=http://0.0.0.0:8080/', 'u=http%3A%2F%2Flocalhost%2Fadmin', 'u=https://a@127.0.0.1/'):
            self.assertTrue(hit('SG-SSRF', q), q)

    def test_fuites_editeurs(self):
        conf = sg8g.extra_options(['data_leak'])
        line = next(l for l in conf.splitlines() if l.startswith('RewriteCond %{REQUEST_URI} (^|/)(\\.(git'))
        pattern = re.match(r'RewriteCond %\{REQUEST_URI\} (.*) \[NC\]$', line).group(1)
        for uri in ('/.ssh/id_rsa', '/.idea/workspace.xml', '/.vscode/sftp.json'):
            self.assertTrue(re.search(pattern, uri, re.I), uri)


class FauxPositifs(unittest.TestCase):
    LEGIT = ('q=' + quote('à suivre... la suite', safe=''), 's=v1...v2', 'q=Bonjour...+merci',
             'signature=' + quote('FmK8gdbh///+IrdP4S0UqZk3vL9xW2c1nR7tYpEa0Ms=', safe=''),
             'signature=FmK8gdbh///+IrdP4S0U', 'return=' + quote('https://www.monsite.fr/merci', safe=''),
             'u=https://localhostel.fr/', 'v=1.0.0.0', 'data=valeur', 'php=8.3')

    def test_injections_silencieuses(self):
        for q in self.LEGIT:
            for ident in list(PATTERNS) + ['SG-WRAPPER']:
                self.assertFalse(hit(ident, q), (ident, q))


@unittest.skipUnless(shutil.which('php'), 'PHP absent')
class Panneau(unittest.TestCase):
    def test_qs019_precochee_a_la_mise_a_jour(self):
        from test_v058 import render
        html = render('0.4.19', True)
        self.assertIn('<strong>8G-QS-019, 8G-QS-039</strong> désactivée', html)
        self.assertIn('data-sgw-prefilled', html)
        self.assertRegex(html, r'name="skip_rules"[^>]*>[^<]*8G-QS-019')

    def test_a_jour_rien_d_impose(self):
        from test_v058 import render
        html = render('0.4.20', False)
        self.assertNotIn('désactivée (faux positifs', html)


@unittest.skipUnless(shutil.which('php'), 'PHP absent')
class Informations(unittest.TestCase):
    """Onglet Informations : limites, dépôt officiel, vérifications ; lecture seule."""

    @classmethod
    def setUpClass(cls):
        import subprocess
        php = r'''<?php
        function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
        $sgAdmin = true; $sgVersion = '0.4.20';
        require ''' + repr(str(ROOT / 'panel' / 'info.php')) + ';'
        cls.html = subprocess.run(['php'], input=php, capture_output=True, text=True, check=True).stdout

    def test_contenu(self):
        for text in ('Dépôt officiel', 'uniquement sur le', 'Corps des requêtes', 'Fichiers servis par Nginx',
                     'Fuzzing de jetons', 'sqlmap 1.10', 'Nikto 2.6'):
            self.assertIn(text, self.html, text)
        count = unittest.TestLoader().discover(str(ROOT / 'tests')).countTestCases()
        self.assertIn(str(count) + ' tests', self.html)
        self.assertNotIn('<form', self.html)

    def test_refus_hors_administrateur(self):
        import subprocess
        php = "<?php $sgAdmin = false; require " + repr(str(ROOT / 'panel' / 'info.php')) + ';'
        out = subprocess.run(['php'], input=php, capture_output=True, text=True)
        self.assertEqual('', out.stdout)

    def test_onglet_et_installation(self):
        self.assertIn("'info'], true)", (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8'))
        self.assertIn("require __DIR__ . '/info.php'", (ROOT / 'panel' / 'view.php').read_text(encoding='utf-8'))
        self.assertIn('publish "$SOURCE/panel/info.php" "$WEB/info.php" 0644', (ROOT / 'install.sh').read_text())
        self.assertIn('info.php', (ROOT / 'uninstall.sh').read_text())


if __name__ == '__main__':
    unittest.main()
