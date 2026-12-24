# SPDX-License-Identifier: GPL-3.0-or-later
"""Test réel mod_rewrite sur un Apache local ; aucune action sur HestiaCP."""
import shutil
import sys
import tempfile
import subprocess
import time
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from contextlib import suppress
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import sg8g

APACHE = shutil.which('apache2')

@unittest.skipUnless(APACHE and Path('/usr/lib/apache2/modules/mod_mpm_event.so').is_file(), 'Apache Debian absent')
class ApacheIntegration(unittest.TestCase):
    def test_profil_wordpress_et_exception_ciblee(self):
        with tempfile.TemporaryDirectory(prefix='sg8g-apache-') as td:
            tmp=Path(td)
            tmp.chmod(0o755)  # Apache www-data doit traverser le dossier temporaire.
            doc=tmp/'htdocs';doc.mkdir()
            (doc/'index.html').write_text('SG8G OK', encoding='ascii')
            (doc/'errors').mkdir()
            (doc/'errors/403.html').write_text('ACCES INTERDIT', encoding='ascii')
            (doc/'image.jpg').write_text('JPG',encoding='ascii')
            for path in ('wp-admin/includes/general.php','wp-includes/version.php','wp-includes/js/tinymce/langs/translation.php','wp-includes/theme-compat/header.php','wp-includes/js/jquery/jquery.min.js','wp-admin/admin-ajax.php'):
                f=doc/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_text('OK',encoding='ascii')
            # Ressources légitimes réellement présentes : vérifie 200, pas seulement != 403.
            public_urls = ('.well-known/security.txt', '.well-known/acme-challenge/test',
                           'robots.txt', 'ads.txt', 'favicon.ico', 'catalogue.csv',
                           'catalogue.xlsx', 'catalogue.zip', 'data.json',
                           'api/service.xml', 'normal.php', 'adminer/index.html')
            for path in public_urls:
                f=doc/path;f.parent.mkdir(parents=True,exist_ok=True)
                f.write_text('PUBLIC', encoding='ascii')
            # Fichiers à risque : 403 même lorsqu'ils sont effectivement présents.
            for path in ('.aws/credentials', '.docker/config.json', 'appsettings.json',
                         'credentials.json', 'wp-config.php.1234', 'test.php.old',
                         'public/export.sql.gz', 'data.sqlite3', 'eval-stdin.php'):
                f=doc/path;f.parent.mkdir(parents=True,exist_ok=True)
                f.write_text('CONFIDENTIEL', encoding='ascii')
            log=tmp/'blocked.log';err=tmp/'error.log';pid=tmp/'httpd.pid';vhost=tmp/'vhost.conf';conf=tmp/'httpd.conf'
            original=sg8g.LOG
            sg8g.LOG=log
            try:
                rules=sg8g.render((Path(__file__).resolve().parents[1]/'app/8g.rules').read_text(), list(sg8g.DEFAULT_OPTIONS) + ['wp_internal_php'], excluded_groups=['URI'], skipped_rules=[],
                    exceptions=[{'rule':'8G-UA-003','method':'GET','path':'/index.html'}])
            finally:
                sg8g.LOG=original
            vhost.write_text(f'''<VirtualHost *:18198>
ServerName test.local
DocumentRoot "{doc}"
ErrorDocument 403 /errors/403.html
<Directory "{doc}">
Require all granted
</Directory>
{rules}
</VirtualHost>
''')
            conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:18198
PidFile {pid}
ErrorLog {err}
LogLevel warn
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
User www-data
Group www-data
Include {vhost}
''')
            check=subprocess.run([APACHE,'-t','-f',str(conf)],capture_output=True,text=True)
            self.assertEqual(0,check.returncode,check.stderr)
            proc=subprocess.Popen([APACHE,'-X','-f',str(conf)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def get(url, method='GET', agent='Mozilla/5.0'):
                req=urllib.request.Request('http://127.0.0.1:18198'+url, method=method,
                                           headers={'User-Agent':agent,'Host':'test.local'})
                try:
                    with urllib.request.urlopen(req,timeout=3) as r:
                        return r.status,dict(r.headers)
                except urllib.error.HTTPError as ex:
                    return ex.code,dict(ex.headers)
            try:
                for _ in range(30):
                    try:
                        code,_=get('/index.html')
                        break
                    except Exception:
                        time.sleep(.1)
                else:
                    self.fail('Apache local indisponible')
                if code != 200:
                    time.sleep(.2)
                    print("SG8G_HTTP_DIAG",log.read_text() if log.exists() else "no log", err.read_text() if err.exists() else "no err")
                self.assertEqual(200,code)
                self.assertEqual(200,get('/index.html','GET','curl/8.4')[0])
                self.assertEqual(403,get('/index.html','POST','curl/8.4')[0])
                self.assertEqual(403,get('/image.jpg','GET','curl/8.4')[0])
                self.assertEqual(403,get('/xmlrpc.php')[0])
                # Même lorsque le groupe URI de 8G est désactivé, Data Leak bloque toujours les fichiers privés.
                self.assertEqual(403,get('/.env')[0])
                self.assertEqual(403,get('/.env.local')[0])
                self.assertEqual(403,get('/private/backups/site.sql.gz')[0])
                # Ajouts V0.4.8 : même si le groupe URI officiel est désactivé.
                for url in ('/.aws/credentials', '/.docker/config.json', '/appsettings.json',
                            '/credentials.json', '/wp-config.php.1234', '/test.php.old',
                            '/test.php~', '/public/export.sql.gz', '/data.sqlite3',
                            '/adminer123/', '/pma2026/', '/eval-stdin.php',
                            '/backdoor.php'):
                    with self.subTest(blocked=url):
                        self.assertEqual(403, get(url)[0])
                # Aucune interdiction générale des fichiers métier ou challenges ACME.
                for url in ('/.well-known/security.txt', '/.well-known/acme-challenge/test',
                            '/robots.txt', '/ads.txt', '/favicon.ico', '/catalogue.csv',
                            '/catalogue.xlsx', '/catalogue.zip', '/data.json',
                            '/api/service.xml', '/normal.php', '/adminer/index.html'):
                    with self.subTest(allowed=url):
                        self.assertEqual(200, get(url)[0])
                self.assertEqual(403,get('/wp-admin/includes/general.php')[0])
                self.assertEqual(403,get('/wp-includes/version.php')[0])
                self.assertEqual(403,get('/wp-includes/js/tinymce/langs/translation.php')[0])
                self.assertEqual(403,get('/wp-includes/theme-compat/header.php')[0])
                self.assertEqual(200,get('/wp-includes/js/jquery/jquery.min.js')[0])
                self.assertEqual(200,get('/wp-admin/admin-ajax.php')[0])
                self.assertEqual(403,get('/?author=1')[0])
                self.assertEqual(403,get('/wp-content/uploads/essai.php.jpg')[0])
                self.assertEqual(403,get('/wp-content/updraft/backup.backup')[0])
                self.assertNotEqual(403,get('/image.jpg')[0])
                self.assertEqual('nosniff',get('/index.html')[1].get('X-Content-Type-Options'))
                time.sleep(.2)
                content=log.read_text()
                self.assertIn('8G-UA-003',content)
                self.assertIn('SG-WP-UPLOAD',content)
                self.assertIn('SG-WP-XMLRPC',content)
                self.assertIn('SG-LEAK',content)
                self.assertIn('SG-FILE-BACKUP',content)
                self.assertIn('SG-DB-DUMP',content)
                self.assertIn('SG-PROBE',content)
                self.assertIn('SG-BACKUP',content)
                self.assertIn('SG-WP-ADMIN-INCLUDES',content)
                self.assertIn('SG-WP-CORE-PHP',content)
                decoded=[sg8g.decode_log_line(line) for line in content.splitlines()]
                self.assertTrue(all(row is not None and row[4] != '-' for row in decoded), content)
                self.assertTrue(any(row[4] == 'SG-WP-XMLRPC' for row in decoded))
                self.assertTrue(any(row[4] == 'SG-WP-UPLOAD' for row in decoded))
            finally:
                proc.terminate()
                with suppress(subprocess.TimeoutExpired): proc.wait(timeout=4)
                if proc.poll() is None: proc.kill()

if __name__=='__main__':unittest.main()
