# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.25 : option « block_pma » (phpMyAdmin / phpPgAdmin servis par l'Alias global HestiaCP)."""
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')
APACHE = shutil.which('apache2')
MODULES = Path('/usr/lib/apache2/modules')
PORT = 18198


class Generateur(unittest.TestCase):
    def test_option_connue_hors_defauts(self):
        self.assertIn('block_pma', sg8g.ALL_OPTIONS)
        self.assertNotIn('block_pma', sg8g.DEFAULT_OPTIONS)
        self.assertNotIn('SG-PMA', sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS)))

    def test_regle_et_entete(self):
        conf = sg8g.render(RAW, ['block_pma'], db_aliases=('dbadmin', 'phpmyadmin'))
        self.assertIn('RewriteCond %{REQUEST_URI} ^/+(dbadmin|phpmyadmin)(/|$) [NC]', conf)
        self.assertIn('RewriteRule ^ - [F,L,E=SG_RULE:SG-PMA,E=SG_MATCH:%0]', conf)
        self.assertIn('# SG8G_DB_ALIASES=dbadmin,phpmyadmin\n', conf)

    def test_phpmyadmin_toujours_bloque(self):
        conf = sg8g.render(RAW, ['block_pma'])
        self.assertIn('^/+(phpmyadmin)(/|$)', conf)
        self.assertIn('# SG8G_DB_ALIASES=phpmyadmin\n', conf)

    def test_entete_vide_sans_option(self):
        self.assertIn('# SG8G_DB_ALIASES=\n', sg8g.render(RAW, ['trace'], db_aliases=('dbadmin',)))

    def test_alias_invalide_refuse(self):
        for bad in ('a b', '../x', 'x|y', 'a$', ''):
            with self.assertRaises(ValueError, msg=bad):
                sg8g.render(RAW, ['block_pma'], db_aliases=(bad,))

    def test_alias_avec_point_echappe(self):
        conf = sg8g.render(RAW, ['block_pma'], db_aliases=('db.admin',))
        self.assertIn(r'(db\.admin|phpmyadmin)', conf)

    def test_catalogue_famille_serveur(self):
        item = next(r for r in sg8g.rules_catalogue(RAW) if r['id'] == 'SG-PMA')
        self.assertEqual('SERVER', item['family'])
        self.assertEqual('block_pma', item['option'])


class AliasHestia(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sg8g-v064-'))
        self.conf = self.tmp / 'hestia.conf'
        self.pma = self.tmp / 'phpmyadmin.inc'
        self.pga = self.tmp / 'phppgadmin.inc'
        self.tools = {'phpmyadmin': ('DB_PMA_ALIAS', self.pma), 'phppgadmin': ('DB_PGA_ALIAS', self.pga)}

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def aliases(self):
        return sg8g.hestia_db_aliases(self.conf, self.tools)

    def test_alias_hestia_conf(self):
        self.conf.write_text("WEB_SYSTEM='apache2'\nDB_PMA_ALIAS='DbAdmin'\nDB_PGA_ALIAS='pgx'\n")
        self.pma.write_text('Alias /DbAdmin /usr/share/phpmyadmin\n')
        # phpPgAdmin absent : son alias est ignoré.
        self.assertEqual(('dbadmin', 'phpmyadmin'), self.aliases())

    def test_alias_edite_a_la_main(self):
        self.conf.write_text("DB_PMA_ALIAS='phpmyadmin'\n")
        self.pma.write_text('# commentaire\nAlias /secretpma /usr/share/phpmyadmin\n<Directory /usr/share/phpmyadmin>\n')
        self.assertEqual(('phpmyadmin', 'secretpma'), self.aliases())

    def test_phppgadmin_installe(self):
        self.conf.write_text("DB_PMA_ALIAS='phpmyadmin'\nDB_PGA_ALIAS='pgx'\n")
        self.pga.write_text('Alias /pgx /usr/share/phppgadmin\n')
        self.assertEqual(('pgx', 'phpmyadmin', 'phppgadmin'), self.aliases())

    def test_fichiers_absents(self):
        self.assertEqual(('phpmyadmin',), self.aliases())

    def test_alias_non_pris_en_charge(self):
        self.conf.write_text("DB_PMA_ALIAS='a|b'\n")
        with self.assertRaises(ValueError):
            self.aliases()

    def test_reapplication_si_alias_change(self):
        folder = self.tmp / 'site'
        folder.mkdir()
        conf = sg8g.render(RAW, ['block_pma'], db_aliases=('dbadmin',))
        for path in sg8g.get_paths(folder):
            path.write_text(conf, encoding='utf-8')
        original = sg8g.current_db_alias_stamp
        try:
            sg8g.current_db_alias_stamp = lambda: 'dbadmin,phpmyadmin'
            state = sg8g.config_info(folder)
            self.assertFalse(state['needs_reapply'])
            self.assertIn('block_pma', state['options'])
            sg8g.current_db_alias_stamp = lambda: 'phpmyadmin,secret'
            state = sg8g.config_info(folder)
            self.assertTrue(state['needs_reapply'])
            self.assertEqual('db_alias', state['reapply_reason'])
            # Alias illisibles : pas d'alerte inventée.
            sg8g.current_db_alias_stamp = lambda: None
            self.assertFalse(sg8g.config_info(folder)['needs_reapply'])
        finally:
            sg8g.current_db_alias_stamp = original


class Panneau(unittest.TestCase):
    def test_option_et_avertissement(self):
        index = (ROOT / 'panel' / 'index.php').read_text()
        view = (ROOT / 'panel' / 'view.php').read_text()
        self.assertIn("'block_pma' =>", index)
        self.assertIn("'block_pma' => ['server',", view)
        self.assertIn('le bouton phpMyAdmin de HestiaCP ne fonctionnera plus', view)
        self.assertIn("'db_alias' ? 'alias phpMyAdmin modifié'", view)


def free(port):
    with socket.socket() as s:
        return s.connect_ex(('127.0.0.1', port)) != 0


@unittest.skipUnless(APACHE and (MODULES / 'mod_rewrite.so').is_file() and (MODULES / 'mod_alias.so').is_file(),
                     'Apache absent')
class ApacheReel(unittest.TestCase):
    """VirtualHost organisé comme HestiaCP : inclusion SmallGuard, puis Alias global de conf.d/*.inc."""

    def start(self, options):
        self.tmp = Path(tempfile.mkdtemp(prefix='sg8g-v064-apache-'))
        (self.tmp / 'logs').mkdir()
        docroot = self.tmp / 'public_html'
        pma = self.tmp / 'phpmyadmin'
        for d in (docroot, pma):
            d.mkdir()
            (d / 'index.html').write_text(d.name)
        original = sg8g.LOG
        sg8g.LOG = self.tmp / 'logs' / 'blocked.log'
        try:
            rules = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS) + options, db_aliases=('gestionbdd',))
        finally:
            sg8g.LOG = original
        self.conf = self.tmp / 'httpd.conf'
        self.conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{PORT}
PidFile {self.tmp}/httpd.pid
ErrorLog {self.tmp}/error.log
LoadModule mpm_event_module {MODULES}/mod_mpm_event.so
LoadModule authz_core_module {MODULES}/mod_authz_core.so
LoadModule rewrite_module {MODULES}/mod_rewrite.so
LoadModule headers_module {MODULES}/mod_headers.so
LoadModule alias_module {MODULES}/mod_alias.so
LoadModule dir_module {MODULES}/mod_dir.so
DirectoryIndex index.html
<Directory "{self.tmp}">
    Require all granted
</Directory>
<VirtualHost 127.0.0.1:{PORT}>
ServerName site.test
DocumentRoot "{docroot}"
{rules}
Alias /phpmyadmin {pma}
Alias /gestionbdd {pma}
</VirtualHost>
''')
        result = subprocess.run([APACHE, '-f', str(self.conf), '-k', 'start'], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        for _ in range(50):
            if not free(PORT):
                break
            time.sleep(0.1)

    def tearDown(self):
        subprocess.run([APACHE, '-f', str(self.conf), '-k', 'stop'], capture_output=True)
        for _ in range(50):
            if free(PORT):
                break
            time.sleep(0.1)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def status(self, path):
        request = urllib.request.Request('http://127.0.0.1:%d%s' % (PORT, path), headers={'Host': 'site.test', 'User-Agent': 'Mozilla/5.0'})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            return opener.open(request, timeout=5).status
        except urllib.error.HTTPError as error:
            return error.code

    def test_blocage(self):
        if not free(PORT):
            self.skipTest('port occupé')
        self.start(['block_pma'])
        for path in ('/phpmyadmin', '/phpmyadmin/', '/phpmyadmin/index.html', '/PhpMyAdmin/', '//phpmyadmin/',
                     '/%70hpmyadmin/', '/phpmyadmin/hestia-sso.php', '/phpmyadmin/?x=1', '/gestionbdd/', '/GESTIONBDD'):
            self.assertEqual(403, self.status(path), path)
        for path, code in (('/', 200), ('/index.html', 200), ('/phpmyadmin-docs/', 404), ('/blog/phpmyadmin/', 404)):
            self.assertEqual(code, self.status(path), path)
        log = (self.tmp / 'logs' / 'blocked.log').read_text()
        self.assertIn('|SG-PMA|', log)

    def test_sans_option_servi(self):
        if not free(PORT):
            self.skipTest('port occupé')
        self.start([])
        self.assertEqual(200, self.status('/phpmyadmin/'))
        self.assertEqual(200, self.status('/gestionbdd/'))
        # 8G-URI-035 (8G d'origine, actif par défaut) refuse déjà /dbadmin/ et /mysqladmin/ :
        # alias HestiaCP à éviter si phpMyAdmin doit rester accessible sur ce domaine.
        self.assertEqual(403, self.status('/dbadmin/'))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


if __name__ == '__main__':
    unittest.main()
