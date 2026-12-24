# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.17 : en-têtes sans doublon, X-Powered-By, Permissions-Policy, catalogue complet."""
import http.client
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')
APACHE = shutil.which('apache2')
PHP = shutil.which('php')
MODULES = Path('/usr/lib/apache2/modules')


class Entetes(unittest.TestCase):
    def test_generation(self):
        text = sg8g.extra_options(['nosniff', 'referrer_policy', 'xframe', 'permissions_policy', 'hide_powered_by'])
        self.assertNotIn('always setifempty', text)
        self.assertIn('Header always set X-Frame-Options "SAMEORIGIN" "expr=-z resp(\'X-Frame-Options\')"', text)
        self.assertIn('Header unset X-Powered-By', text)
        self.assertIn('Header always unset X-Powered-By', text)
        self.assertNotIn('payment', text)
        self.assertIn('geolocation=(self)', text)

    def test_options_par_defaut(self):
        self.assertIn('hide_powered_by', sg8g.DEFAULT_OPTIONS)
        self.assertNotIn('permissions_policy', sg8g.DEFAULT_OPTIONS)

    def test_reenregistrement_avant_0417(self):
        with tempfile.TemporaryDirectory() as tmp:
            for version, expected in [('0.4.17', True), ('0.4.22', True), ('0.4.27', True), ('0.4.31', True), ('0.4.47', True), ('0.4.48', False)]:
                for path in sg8g.get_paths(Path(tmp)):
                    path.write_text('# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_GENERATOR=' + version + '\n')
                self.assertEqual(expected, sg8g.config_info(Path(tmp))['needs_reapply'], version)


class Catalogue(unittest.TestCase):
    def setUp(self):
        self.catalogue = sg8g.rules_catalogue(RAW)
        self.ids = {r['id'] for r in self.catalogue}

    def test_toutes_les_regles(self):
        self.assertEqual(len(self.catalogue), len(self.ids))
        self.assertEqual(121, sum(r['family'] == '8G' for r in self.catalogue))
        for ident in sg8g.RULE_NAMES:
            if ident.startswith('SG-'):
                self.assertIn(ident, self.ids)
        for ident in ('APACHE-DECODE', 'HDR-HIDE-POWERED-BY', 'HDR-PERMISSIONS-POLICY', 'HDR-XFRAME'):
            self.assertIn(ident, self.ids)
        families = {r['family'] for r in self.catalogue}
        self.assertEqual({'8G'} | set(sg8g.CATALOGUE_FAMILIES), families)

    def test_expressions_identiques_a_la_configuration(self):
        conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS) + ['ai_bots', 'ai_search', 'sg_injections', 'empty_ua', 'honeypot'])
        for rule in self.catalogue:
            if rule['family'] in ('SMALLGUARD', 'AI') and rule['id'] != 'APACHE-DECODE':
                for line in rule['pattern'].splitlines():
                    self.assertIn(line, conf, rule['id'])
        by_id = {r['id']: r for r in self.catalogue}
        self.assertEqual('ai_bots', by_id['SG-AI-BOT']['option'])
        self.assertEqual('sg_injections,apache_decode', by_id['SG-ENCODING']['option'])
        self.assertIn('Perishable', by_id['SG-AI-BOT']['source'])
        self.assertEqual('Phenix Info', by_id['SG-SQLI']['source'])

    def test_panneau(self):
        view = (ROOT / 'panel' / 'view.php').read_text(encoding='utf-8')
        self.assertIn('Catalogue des règles', view)
        self.assertIn('$sgFamilies = [', view)
        self.assertIn("preg_match('/^(8G|SG)-/'", view)  # HDR-* et APACHE-DECODE hors exceptions
        for key in ('hide_powered_by', 'permissions_policy'):
            self.assertIn("'" + key + "' => ['headers'", view)
        index = (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8')
        self.assertIn("'hide_powered_by' => 'Masquer X-Powered-By", index)


@unittest.skipUnless(APACHE and PHP and (MODULES / 'mod_proxy_http.so').is_file(), 'Apache, mod_proxy_http ou PHP absent')
class EntetesApacheReel(unittest.TestCase):
    """Derrière un proxy PHP (comme PHP-FPM) : pas de doublon, X-Powered-By retiré, .htaccess prioritaire."""

    def test_entetes(self):
        with tempfile.TemporaryDirectory(prefix='sg8g-v057-') as td:
            tmp = Path(td); tmp.chmod(0o755)
            app = tmp / 'app.php'
            app.write_text("<?php if (isset($_GET['own'])) { header('X-Frame-Options: DENY'); header('Permissions-Policy: geolocation=*'); } echo 'ok';")
            doc = tmp / 'htdocs'; (doc / 'always').mkdir(parents=True)
            (doc / 'always' / 'index.html').write_text('ok'); (doc / 'index.html').write_text('ok')
            (doc / 'always' / '.htaccess').write_text('Header always set X-Frame-Options "DENY"\n')
            php = subprocess.Popen([PHP, '-S', '127.0.0.1:18196', str(app)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            original = sg8g.LOG; sg8g.LOG = tmp / 'blocked.log'
            try:
                rules = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS) + ['xframe', 'permissions_policy'])
            finally:
                sg8g.LOG = original
            conf = tmp / 'httpd.conf'
            conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:18195
PidFile {tmp}/httpd.pid
ErrorLog {tmp}/error.log
LoadModule mpm_event_module {MODULES}/mod_mpm_event.so
LoadModule authz_core_module {MODULES}/mod_authz_core.so
LoadModule rewrite_module {MODULES}/mod_rewrite.so
LoadModule headers_module {MODULES}/mod_headers.so
LoadModule proxy_module {MODULES}/mod_proxy.so
LoadModule proxy_http_module {MODULES}/mod_proxy_http.so
User www-data
Group www-data
<VirtualHost *:18195>
ServerName test.local
DocumentRoot "{doc}"
<Directory "{doc}">
Require all granted
AllowOverride FileInfo
</Directory>
ProxyPass /php http://127.0.0.1:18196/
{rules}
</VirtualHost>
''')
            check = subprocess.run([APACHE, '-t', '-f', str(conf)], capture_output=True, text=True)
            self.assertEqual(0, check.returncode, check.stderr)
            proc = subprocess.Popen([APACHE, '-X', '-f', str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            def headers(path):
                c = http.client.HTTPConnection('127.0.0.1', 18195, timeout=3)
                c.request('GET', path, headers={'Host': 'test.local', 'User-Agent': 'Mozilla/5.0 Chrome/131'})
                r = c.getresponse(); r.read(); out = r.getheaders(); c.close()
                return [(k.lower(), v) for k, v in out]
            try:
                for _ in range(40):
                    try:
                        headers('/'); headers('/php'); break
                    except OSError:
                        time.sleep(.1)
                plain = headers('/php')
                self.assertNotIn('x-powered-by', [k for k, _ in plain])
                self.assertEqual([('x-frame-options', 'SAMEORIGIN')], [h for h in plain if h[0] == 'x-frame-options'])
                own = headers('/php?own=1')
                self.assertEqual([('x-frame-options', 'DENY')], [h for h in own if h[0] == 'x-frame-options'])
                self.assertEqual([('permissions-policy', 'geolocation=*')], [h for h in own if h[0] == 'permissions-policy'])
                self.assertEqual(1, sum(k == 'x-content-type-options' for k, _ in own))
                htaccess = headers('/always/')
                self.assertEqual([('x-frame-options', 'DENY')], [h for h in htaccess if h[0] == 'x-frame-options'])
            finally:
                proc.terminate(); proc.wait(timeout=5)
                php.terminate(); php.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
