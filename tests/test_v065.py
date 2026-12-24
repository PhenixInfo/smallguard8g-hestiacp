# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.26 : option « static_cache » (cache navigateur des fichiers statiques servis par Apache)."""
import http.client
import shutil
import socket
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
PORT, BACKEND = 18199, 18200
NEEDED = ('mod_headers.so', 'mod_expires.so', 'mod_mime.so', 'mod_proxy.so', 'mod_proxy_http.so')


class Generateur(unittest.TestCase):
    def test_option_hors_defauts(self):
        self.assertIn('static_cache', sg8g.ALL_OPTIONS)
        self.assertNotIn('static_cache', sg8g.DEFAULT_OPTIONS)
        self.assertNotIn('max-age=', sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS)))

    def test_directive(self):
        conf = sg8g.render(RAW, ['static_cache'])
        self.assertIn('Header set Cache-Control "public, max-age=31536000" "expr=-z resp(\'Cache-Control\')'
                      ' && %{REQUEST_STATUS} =~ /^(200|304)$/', conf)
        self.assertIn('<IfModule mod_headers.c>', conf)

    def test_extensions(self):
        import re
        pattern = re.compile(r'\.(' + sg8g.STATIC_CACHE_EXT + r')$', re.I)
        for name in ('a.css', 'b.JS', 'c.mjs', 'd.woff2', 'e.woff', 'f.ttf', 'g.webp', 'h.avif', 'i.jpg', 'j.jpeg',
                     'k.svg', 'l.mp4', 'm.webm', 'n.ico', 'o.ogg'):
            self.assertTrue(pattern.search('/x/' + name), name)
        for name in ('a.php', 'b.html', 'c.htm', 'd.json', 'e.xml', 'f.pdf', 'g.zip', 'h.txt', 'i.map', 'j.css.php',
                     'k.jsp', 'l.jsx', 'feed', 'sitemap.xml'):
            self.assertFalse(pattern.search('/x/' + name), name)


class Panneau(unittest.TestCase):
    def test_groupe_performance(self):
        index = (ROOT / 'panel' / 'index.php').read_text()
        view = (ROOT / 'panel' / 'view.php').read_text()
        self.assertIn("'static_cache' =>", index)
        self.assertIn("'performance' => ['Performance',", view)
        self.assertIn("'static_cache' => ['performance',", view)


def free(port):
    with socket.socket() as s:
        return s.connect_ex(('127.0.0.1', port)) != 0


@unittest.skipUnless(APACHE and PHP and all((MODULES / m).is_file() for m in NEEDED), 'Apache ou PHP absent')
class ApacheReel(unittest.TestCase):
    def setUp(self):
        if not (free(PORT) and free(BACKEND)):
            self.skipTest('port occupé')
        self.tmp = Path(tempfile.mkdtemp(prefix='sg8g-v065-'))
        doc = self.tmp / 'htdocs'
        for d in ('exp', 'own', 'img'):
            (doc / d).mkdir(parents=True)
        for name in ('style.css', 'app.js', 'page.html', 'data.json', 'doc.pdf', 'exp/style.css', 'own/style.css'):
            (doc / name).write_text('x')
        (doc / 'img' / 'logo.png').write_bytes(b'\x89PNG\r\n')
        (doc / 'font.woff2').write_bytes(b'wOF2')
        (doc / 'exp' / '.htaccess').write_text('ExpiresActive On\nExpiresByType text/css "access plus 1 hour"\n')
        (doc / 'own' / '.htaccess').write_text('Header set Cache-Control "no-cache"\n')
        app = self.tmp / 'app.php'
        app.write_text("<?php if (str_contains($_SERVER['REQUEST_URI'], 'private')) { header('Cache-Control: private, no-store'); }"
                       " header('Content-Type: text/css'); echo 'body{}';")
        self.php = subprocess.Popen([PHP, '-S', '127.0.0.1:%d' % BACKEND, str(app)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rules = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS) + ['static_cache']).replace(str(sg8g.LOG.parent), str(self.tmp))
        self.conf = self.tmp / 'httpd.conf'
        self.conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{PORT}
PidFile {self.tmp}/httpd.pid
ErrorLog {self.tmp}/error.log
TypesConfig /etc/mime.types
LoadModule mpm_event_module {MODULES}/mod_mpm_event.so
LoadModule authz_core_module {MODULES}/mod_authz_core.so
LoadModule rewrite_module {MODULES}/mod_rewrite.so
LoadModule headers_module {MODULES}/mod_headers.so
LoadModule expires_module {MODULES}/mod_expires.so
LoadModule mime_module {MODULES}/mod_mime.so
LoadModule proxy_module {MODULES}/mod_proxy.so
LoadModule proxy_http_module {MODULES}/mod_proxy_http.so
<VirtualHost 127.0.0.1:{PORT}>
ServerName site.test
DocumentRoot "{doc}"
<Directory "{doc}">
Require all granted
AllowOverride FileInfo Indexes
</Directory>
ProxyPass /dyn/ http://127.0.0.1:{BACKEND}/
{rules}
</VirtualHost>
''')
        check = subprocess.run([APACHE, '-t', '-f', str(self.conf)], capture_output=True, text=True)
        self.assertEqual(0, check.returncode, check.stderr)
        self.httpd = subprocess.Popen([APACHE, '-X', '-f', str(self.conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if not free(PORT) and not free(BACKEND):
                break
            time.sleep(0.1)

    def tearDown(self):
        self.httpd.terminate(); self.httpd.wait(timeout=5)
        self.php.terminate(); self.php.wait(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def get(self, path, extra=None):
        c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=5)
        c.request('GET', path, headers={'Host': 'site.test', 'User-Agent': 'Mozilla/5.0 Chrome/131', **(extra or {})})
        r = c.getresponse(); r.read()
        values = [v for k, v in r.getheaders() if k.lower() == 'cache-control']
        status, etag = r.status, r.getheader('ETag')
        c.close()
        return status, values, etag

    def test_cache(self):
        year = ['public, max-age=31536000']
        for path in ('/style.css', '/style.css?ver=6.7', '/app.js', '/img/logo.png', '/font.woff2', '/IMG/../img/logo.png'):
            status, values, _ = self.get(path)
            self.assertEqual((200, year), (status, values), path)
        # Revalidation : la durée accompagne aussi la 304.
        _, _, etag = self.get('/style.css')
        status, values, _ = self.get('/style.css', {'If-None-Match': etag})
        self.assertEqual((304, year), (status, values))
        # Pas de cache long : HTML, JSON, documents, 404, PHP.
        for path in ('/page.html', '/data.json', '/doc.pdf', '/absent.png', '/absent.css'):
            status, values, _ = self.get(path)
            self.assertEqual([], values, path)
        # Ressource produite par un script (.css) : mise en cache ; Cache-Control de l'application conservé.
        self.assertEqual((200, year), self.get('/dyn/gen.css')[:2])
        self.assertEqual((200, ['private, no-store']), self.get('/dyn/private.css')[:2])
        self.assertEqual([], self.get('/dyn/page.php')[1])
        # .htaccess prioritaire : mod_expires et Header set.
        self.assertEqual((200, ['max-age=3600']), self.get('/exp/style.css')[:2])
        self.assertEqual((200, ['no-cache']), self.get('/own/style.css')[:2])


if __name__ == '__main__':
    unittest.main()
