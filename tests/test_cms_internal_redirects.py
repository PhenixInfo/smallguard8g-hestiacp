# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette Apache d'un CMS a controleur frontal (WordPress / PrestaShop)."""
import http.client
import socket
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from contextlib import suppress
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import sg8g

ROOT = Path(__file__).resolve().parents[1]
APACHE = shutil.which('apache2')

@unittest.skipUnless(APACHE and Path('/usr/lib/apache2/modules/mod_mpm_event.so').exists(), 'Apache de recette absent')
class TestCMSApache(unittest.TestCase):
    def test_routes_cms_exception_et_journal_fiable(self):
        with tempfile.TemporaryDirectory(prefix='sg8g-cms-') as td:
            d = Path(td)
            d.chmod(0o755)
            public = d/'public'; public.mkdir()
            (public/'index.html').write_text('ACCUEIL', encoding='utf-8')
            (public/'error403.html').write_text('BLOQUE', encoding='utf-8')
            # Important : deux passes de rewrite Apache pour les URLs metier.
            (public/'.htaccess').write_text('''RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ /index.html [L]
Header always set X-Frame-Options "DENY"
''', encoding='ascii')
            with socket.socket() as sk:
                sk.bind(('127.0.0.1', 0)); port = sk.getsockname()[1]
            with patch.object(sg8g, 'LOG', d/'blocked.log'):
                vhost = sg8g.render((ROOT/'app/8g.rules').read_text('ascii'), list(sg8g.DEFAULT_OPTIONS)+['xframe'],
                    skipped_rules=sg8g.DEFAULT_SKIP_RULES,
                    exceptions=[{'rule': '8G-QS-007', 'method': 'GET', 'path': '/wc-api/callback'},
                                {'rule': '8G-UA-002', 'method': 'GET', 'path': '/monitoring/health'}])
            conf = d/'httpd.conf'
            conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{port}
PidFile "{d}/apache.pid"
ErrorLog "{d}/error.log"
LogLevel warn
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
DirectoryIndex index.html
User www-data
Group www-data
<VirtualHost 127.0.0.1:{port}>
ServerName test.local
DocumentRoot "{public}"
<Directory "{public}">
AllowOverride All
Options +FollowSymLinks -Indexes
Require all granted
</Directory>
ErrorDocument 403 /error403.html
{vhost}
</VirtualHost>
''', encoding='utf-8')
            check = subprocess.run([APACHE, '-t','-f',str(conf)], capture_output=True, text=True)
            self.assertEqual(0, check.returncode, check.stderr)
            proc = subprocess.Popen([APACHE,'-X','-f',str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            def get(path, method='GET', headers=None):
                con = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                h={'Host':'test.local','User-Agent':'Mozilla/5.0'}
                h.update(headers or {})
                try:
                    con.request(method, path, headers=h)
                    resp=con.getresponse()
                    return resp.status, dict(resp.getheaders()), resp.read()
                finally:
                    con.close()
            try:
                for _ in range(40):
                    try:
                        if get('/index.html')[0] == 200: break
                    except OSError: time.sleep(.1)
                else: self.fail('Apache local indisponible')
                # Trafic legitime sur des routes CMS, y compris la recherche auteur admin.
                for path in ('/route-wordpress/', '/wc-api/callback?x=0x00',
                             '/monitoring/health','/wp-admin/edit.php?post_type=post&author=1',
                             '/wp-json/wp/v2/users/me', '/?rest_route=/wp/v2/users'):
                    with self.subTest(path=path):
                        hdr = {'User-Agent':'monitor%0a'} if path=='/monitoring/health' else {}
                        if 'wp/v2/users' in path:
                            # V0.4.22 : liste des comptes servie seulement avec une session WordPress.
                            self.assertEqual(403, get(path,headers=hdr)[0])
                            hdr = {'Cookie': 'wordpress_logged_in_3f2a=admin%7C1700000000%7Cx'}
                        self.assertEqual(200, get(path,headers=hdr)[0])
                # Meme signature sur une autre URL = bloquee.
                self.assertEqual(403,get('/autre-route?x=0x00')[0])
                self.assertEqual(403,get('/?author=1')[0])
                self.assertEqual(403,get('/?author=%31')[0])
                self.assertEqual(403,get('/xmlrpc.php',method='POST')[0])
                self.assertEqual(200,get('/autre-route', headers={'Cookie':"CookieConsent=abc%27def"})[0])
                # 403: la page d'erreur ne doit pas se faire rebloquer en boucle (500).
                time.sleep(.15)
                text=(d/'blocked.log').read_text('utf-8')
                rows=[sg8g.decode_log_line(x) for x in text.splitlines()]
                self.assertTrue(all(x is not None for x in rows), text)
                self.assertTrue(all(x[4]!='-' for x in rows), text)
                self.assertTrue(any(x[4]=='SG-WP-XMLRPC' and x[5]=='POST' and x[6]=='/xmlrpc.php' and x[7]=='403' for x in rows),text)
                self.assertTrue(any(x[4]=='8G-QS-007' and x[6]=='/autre-route' for x in rows),text)
                self.assertFalse(any(x[6]=='/wc-api/callback' for x in rows), text)
                self.assertFalse(any(x[6]=='/monitoring/health' for x in rows), text)
                code, headers, _ = get('/index.html')
                self.assertEqual(200, code)
                self.assertEqual('DENY', headers.get('X-Frame-Options'))
            finally:
                proc.terminate()
                with suppress(subprocess.TimeoutExpired): proc.wait(timeout=5)
                if proc.poll() is None: proc.kill()

    def test_option_rest_retiree_mais_journal_historique_lisible(self):
        self.assertNotIn('wp_rest_users', sg8g.ALL_OPTIONS)
        self.assertNotIn('SG-WP-REST-USERS', sg8g.RULE_NAMES)
        self.assertIn('SG-WP-REST-USERS', sg8g.LEGACY_RULE_NAMES)

    def test_validation_exceptions_encodage(self):
        ids={'8G-QS-007'}
        with self.assertRaises(ValueError):
            sg8g.check_exceptions([{'rule':'8G-QS-007','method':'GET','path':'/encoded%20path'}],ids)

if __name__=='__main__': unittest.main()
