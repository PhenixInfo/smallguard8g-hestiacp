# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.23 : journalisation conditionnée au répertoire des journaux (<IfFile>) et règles
SG-XSS / SG-RCE / SG-WRAPPER complétées après les campagnes Wapiti, sans faux positif sur du texte."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')
APACHE = shutil.which('apache2')
MODULES = Path('/usr/lib/apache2/modules')
DECODED = [(k, re.compile(sg8g.slash_or_2f(p), re.I)) for k, p in sg8g.SG_INJECTIONS]
DECODED.append(('SG-WRAPPER', re.compile(sg8g.slash_or_2f(sg8g.SG_WRAPPERS), re.I)))


def unescape(query):
    return re.sub(r'%(?!2[fF])([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), query)


def blocked(value):
    query = unescape('p=' + quote(value, safe=''))
    return next((k for k, p in DECODED if p.search(query)), None)


class Journalisation(unittest.TestCase):
    def test_bloc_iffile(self):
        conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS))
        start = conf.index('<IfFile "' + str(sg8g.LOG.parent) + '">')
        self.assertLess(start, conf.index('CustomLog'))
        self.assertLess(conf.index('CustomLog'), conf.index('</IfFile>'))
        self.assertEqual(1, conf.count('CustomLog'))

    @unittest.skipUnless(APACHE and (MODULES / 'mod_rewrite.so').is_file(), 'Apache absent')
    def test_apache_demarre_sans_repertoire_de_journaux(self):
        with tempfile.TemporaryDirectory(prefix='sg8g-v063-') as td:
            tmp = Path(td)
            original = sg8g.LOG
            sg8g.LOG = tmp / 'absent' / 'blocked.log'
            try:
                rules = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS))
            finally:
                sg8g.LOG = original
            conf = tmp / 'httpd.conf'
            conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:18197
PidFile {tmp}/httpd.pid
ErrorLog {tmp}/error.log
LoadModule mpm_event_module {MODULES}/mod_mpm_event.so
LoadModule authz_core_module {MODULES}/mod_authz_core.so
LoadModule rewrite_module {MODULES}/mod_rewrite.so
LoadModule headers_module {MODULES}/mod_headers.so
<VirtualHost *:18197>
ServerName test.local
DocumentRoot "{tmp}"
{rules}
</VirtualHost>
''')
            check = subprocess.run([APACHE, '-t', '-f', str(conf)], capture_output=True, text=True)
            self.assertIn('Syntax OK', check.stderr, check.stderr)


class CampagnesWapiti(unittest.TestCase):
    def test_commandes(self):
        for value in (';env;', '|env', '&&env', '127.0.0.1\nenv;', '&set&', 'a`sleep 60`', 'a;sleep 60;', 'a|sleep 60;',
                      '&ping -n 25 127.0.0.1&', 'x;timeout 5 ls'):
            self.assertEqual('SG-RCE', blocked(value), value)

    def test_xss(self):
        for value in ('<body/oNpagEshoW=(confirm)(/x/)>', '"autofocus/onfocus="alert(/x/)', "' onerRor='((prompt))`x`",
                      '"style="animation-name:x;" onanimationend="alert(1)"', ' autofocus onfocus=alert(`x`)'):
            self.assertEqual('SG-XSS', blocked(value), value)

    def test_wrapper_data_sans_barres(self):
        self.assertEqual('SG-WRAPPER', blocked('data:;base64,PD9waHAgZWNobyAx'))
        self.assertEqual('SG-WRAPPER', blocked('data:text/plain;base64,PD9waHA'))

    def test_textes_ordinaires(self):
        for value in ("l'on peut=", "it's on sale=yes", "C'est l'onze=(match)", 'jeu; set de 3', 'Bonjour; ping pong',
                      'Bonjour ; sleep well', 'sleep 8 heures', 'rock && roll', 'data:image', '"on fire"=(x)', 'prix (TTC)',
                      'onclick', 'réunion; on a vu='):
            self.assertIsNone(blocked(value), value)


if __name__ == '__main__':
    unittest.main()
