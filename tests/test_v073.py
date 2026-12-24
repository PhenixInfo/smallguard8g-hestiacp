# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.38 : HestiaCP 1.10.11 (phpMyAdmin servi par nginx, v-list-sys-inventory)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

# Fichier installé par HestiaCP 1.10.11 (install/deb/nginx/phpmyadmin.inc), alias remplacé.
PMA_NGINX = """location /%s {
	alias /usr/share/phpmyadmin/;
	index index.php;

	location ~ /(libraries|setup|templates|locale) {
		deny   all;
		return 404;
	}

	location ~ ^/%s/(?<pma_php>.*\\.php)$ {
		alias         /usr/share/phpmyadmin/$pma_php;
		fastcgi_pass  unix:/run/php/www.sock;
	}
}
"""
OPTIONS = sorted(set(sg8g.DEFAULT_OPTIONS) | {'block_pma'})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.folder = self.tmp / 'home' / 'demo' / 'conf' / 'web' / 'demo.fr'
        self.folder.mkdir(parents=True)
        (self.folder / 'apache2.conf').write_text('IncludeOptional x/apache2.conf_*\n')
        (self.folder / 'apache2.ssl.conf').write_text('IncludeOptional x/apache2.ssl.conf_*\n')
        (self.folder / 'nginx.conf').write_text('include /etc/nginx/conf.d/phpmyadmin.inc*;\ninclude x/nginx.conf_*;\n')
        (self.folder / 'nginx.ssl.conf').write_text('include /etc/nginx/conf.d/phpmyadmin.inc*;\ninclude x/nginx.ssl.conf_*;\n')
        self.etc = self.tmp / 'etc'
        (self.etc / 'apache2').mkdir(parents=True)
        (self.etc / 'nginx').mkdir()
        self.pma = self.etc / 'nginx' / 'phpmyadmin.inc'
        self.pma.write_text(PMA_NGINX % ('phpmyadmin', 'phpmyadmin'))
        self.conf = self.tmp / 'hestia.conf'
        self.conf.write_text("DB_PMA_ALIAS='phpmyadmin'\n")
        self.calls = []
        self.fail = None
        self.patches = [
            patch.object(sg8g, 'DB_TOOLS', {'phpmyadmin': ('DB_PMA_ALIAS', self.etc / 'apache2' / 'phpmyadmin.inc'),
                                            'phppgadmin': ('DB_PGA_ALIAS', self.etc / 'apache2' / 'phppgadmin.inc')}),
            patch.object(sg8g, 'NGINX_DB_TOOLS', {'phpmyadmin': self.pma, 'phppgadmin': self.etc / 'nginx' / 'phppgadmin.inc'}),
            patch.object(sg8g, 'HESTIA_CONF', self.conf),
            patch.object(sg8g, 'root_required'), patch.object(sg8g, 'install_logs'), patch.object(sg8g, 'hestia_log'),
            patch.object(sg8g, 'assert_domain', return_value=self.folder),
            patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules'),
            patch.object(sg8g, 'run', side_effect=self.fake_run),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fake_run(self, args):
        self.calls.append(list(args))
        if self.fail and list(args) == self.fail:
            return SimpleNamespace(returncode=1, stderr='refus', stdout='')
        return SimpleNamespace(returncode=0, stderr='', stdout='')

    def nginx_files(self):
        return [self.folder / 'nginx.conf_smallguard8g', self.folder / 'nginx.ssl.conf_smallguard8g']


class Alias(Base):
    def test_alias_lus_dans_nginx(self):
        self.pma.write_text(PMA_NGINX % ('dbprive', 'dbprive'))
        (self.etc / 'nginx' / 'phppgadmin.inc').write_text('location ^~ /pgprive {\n}\n')
        self.assertEqual(('dbprive', 'pgprive', 'phpmyadmin', 'phppgadmin'), sg8g.hestia_db_aliases())

    def test_modele_non_remplace(self):
        # Vu en production après la mise à jour 1.10.11 : phppgadmin.inc copié sans remplacer %pga_alias%.
        (self.etc / 'nginx' / 'phppgadmin.inc').write_text(
            'location /%pga_alias% {\n\tlocation ~ ^/%pga_alias%/(?<pga_php>.*\\.php)$ {\n\t}\n}\n')
        self.assertEqual(('phpmyadmin', 'phppgadmin'), sg8g.hestia_db_aliases())
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertIn('(phpmyadmin|phppgadmin)', self.nginx_files()[0].read_text())

    def test_alias_invalide_nomme(self):
        self.conf.write_text("DB_PMA_ALIAS='pma;x'\n")
        with self.assertRaisesRegex(ValueError, '« pma;x ».*hestia.conf \\(DB_PMA_ALIAS\\)'):
            sg8g.hestia_db_aliases()
        self.conf.write_text("DB_PMA_ALIAS='phpmyadmin'\n")
        self.pma.write_text('location /pma$x {\n}\n')
        with self.assertRaisesRegex(ValueError, 'pma\\$x.*phpmyadmin.inc'):
            sg8g.hestia_db_aliases()

    def test_sans_phppgadmin(self):
        self.assertEqual(('phpmyadmin',), sg8g.hestia_db_aliases())

    def test_rendu(self):
        text = sg8g.render_nginx(('phpmyadmin', 'pma.prive'))
        self.assertTrue(text.startswith(sg8g.NGINX_HEADER))
        # error_page dans un bloc server annulerait les pages 404 et 50x héritées de HestiaCP.
        self.assertNotIn('\nerror_page', text)
        self.assertIn('if ($uri ~* "^/+(phpmyadmin|pma\\.prive)(/|$)") {', text)
        with self.assertRaises(ValueError):
            sg8g.render_nginx(('pma;return',))


class Application(Base):
    def test_ecrit_nginx_et_recharge(self):
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        for path in self.nginx_files():
            self.assertIn('return 403;', path.read_text())
            self.assertNotIn('error_page', path.read_text())
        self.assertEqual([['/usr/sbin/apache2ctl', 'configtest'], ['/usr/sbin/nginx', '-t'],
                          ['/usr/bin/systemctl', 'reload', 'apache2'], ['/usr/bin/systemctl', 'reload', 'nginx']], self.calls)
        info = sg8g.config_info(self.folder)
        self.assertEqual((True, False, ''), (info['active'], info['needs_reapply'], info['reapply_reason']))

    def test_nginx_inchange_pas_de_rechargement(self):
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.calls.clear()
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertNotIn(['/usr/bin/systemctl', 'reload', 'nginx'], self.calls)

    def test_sans_option_pas_de_nginx(self):
        sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS), False)
        self.assertFalse(any(path.exists() for path in self.nginx_files()))
        self.assertNotIn(['/usr/sbin/nginx', '-t'], self.calls)

    def test_option_retiree_puis_desactivation(self):
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS), False)
        self.assertFalse(any(path.exists() for path in self.nginx_files()))
        self.assertIn(['/usr/bin/systemctl', 'reload', 'nginx'], self.calls[-2:])
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        sg8g._apply_locked('demo', 'demo.fr', [], True)
        self.assertFalse(any(path.exists() for path in self.nginx_files() + sg8g.get_paths(self.folder)))

    def test_retour_arriere_si_nginx_refuse(self):
        self.fail = ['/usr/sbin/nginx', '-t']
        with self.assertRaisesRegex(RuntimeError, 'Validation nginx'):
            sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertFalse(any(path.exists() for path in self.nginx_files() + sg8g.get_paths(self.folder)))
        self.assertEqual(['/usr/bin/systemctl', 'reload', 'nginx'], self.calls[-1])

    def test_ancien_error_page_a_reenregistrer(self):
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        for path in self.nginx_files():  # fichier tel qu'écrit par la V0.4.38 et la V0.4.39
            path.write_text(path.read_text().replace('if ($uri', 'error_page 403 /error/403.html;\nif ($uri'))
        info = sg8g.config_info(self.folder)
        self.assertEqual((True, 'nginx_error_page'), (info['needs_reapply'], info['reapply_reason']))
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertFalse(sg8g.config_info(self.folder)['needs_reapply'])

    def test_modele_nginx_sans_include(self):
        (self.folder / 'nginx.ssl.conf').write_text('include /etc/nginx/conf.d/phpmyadmin.inc*;\n')
        with self.assertRaisesRegex(RuntimeError, 'nginx.ssl.conf_'):
            sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertFalse(any(path.exists() for path in self.nginx_files() + sg8g.get_paths(self.folder)))

    def test_serveur_sans_nginx_pour_phpmyadmin(self):
        self.pma.unlink()  # avant 1.10.11, ou Apache seul
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertFalse(any(path.exists() for path in self.nginx_files()))

    def test_domaine_sans_proxy_nginx(self):
        (self.folder / 'nginx.conf').unlink()
        (self.folder / 'nginx.ssl.conf').unlink()
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertFalse(any(path.exists() for path in self.nginx_files()))

    def test_fichier_nginx_tiers_protege(self):
        self.nginx_files()[0].write_text('# fichier de l’administrateur\n')
        with self.assertRaisesRegex(RuntimeError, 'non géré'):
            sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)
        self.assertEqual('# fichier de l’administrateur\n', self.nginx_files()[0].read_text())


class Etat(Base):
    def test_a_reenregistrer_apres_maj_hestiacp(self):
        self.pma.unlink()
        sg8g._apply_locked('demo', 'demo.fr', OPTIONS, False)  # configuration enregistrée avant la 1.10.11
        self.pma.write_text(PMA_NGINX % ('phpmyadmin', 'phpmyadmin'))  # la mise à jour installe phpMyAdmin dans nginx
        info = sg8g.config_info(self.folder)
        self.assertEqual((True, 'nginx_pma'), (info['needs_reapply'], info['reapply_reason']))

    def test_reste_nginx_orphelin(self):
        self.nginx_files()[0].write_text(sg8g.render_nginx(('phpmyadmin',)))
        info = sg8g.config_info(self.folder)
        self.assertEqual((False, True), (info['active'], info['half_config']))


class Inventaire(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.tool = self.tmp / 'v-list-sys-inventory'
        self.tool.write_text('#!/bin/sh\n')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def inventory(self, stdout, returncode=0):
        with patch.object(sg8g, 'HESTIA_INVENTORY', self.tool), \
             patch.object(sg8g, 'run', return_value=SimpleNamespace(returncode=returncode, stdout=stdout, stderr='')):
            return sg8g.hestia_inventory()

    def test_lecture(self):
        data = {'admin': {'WEB': {'exemple.fr': {}, 'b.fr': {}}, 'MAIL': {}},
                'client': {'WEB': {}}, '../x': {'WEB': {'pirate.fr': {}}},
                'autre': {'WEB': {'bad domain': {}, 'ok.fr': {}}}}
        self.assertEqual([('admin', 'b.fr'), ('admin', 'exemple.fr'), ('autre', 'ok.fr')], self.inventory(json.dumps(data)))

    def test_repli(self):
        self.assertIsNone(self.inventory('pas du json'))
        self.assertIsNone(self.inventory('{}', returncode=1))
        self.assertIsNone(self.inventory('[]'))
        with patch.object(sg8g, 'HESTIA_INVENTORY', self.tmp / 'absent'):
            self.assertIsNone(sg8g.hestia_inventory())

    def test_liste_des_domaines_en_un_appel(self):
        calls = []
        with patch.object(sg8g, 'root_required'), patch.object(sg8g, 'hestia_inventory', return_value=[('demo', 'demo.fr')]), \
             patch.object(sg8g, 'run', side_effect=lambda args: calls.append(args)), \
             patch.object(sg8g, 'config_info', return_value={'active': False}), \
             patch.object(sg8g.Path, 'is_dir', return_value=True), patch.object(sg8g.Path, 'is_symlink', return_value=False):
            found = sg8g.domain_list()
        self.assertEqual([{'user': 'demo', 'domain': 'demo.fr', 'active': False}], found)
        self.assertEqual([], calls)  # ni v-list-users ni v-list-web-domains


@unittest.skipUnless(shutil.which('nginx'), 'nginx absent')
class NginxReel(unittest.TestCase):
    """Configuration générée chargée par un vrai nginx, avec le phpmyadmin.inc de HestiaCP 1.10.11."""

    def test_syntaxe(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'pma.inc').write_text(PMA_NGINX % ('phpmyadmin', 'phpmyadmin'))
            (tmp / 'nginx.conf_smallguard8g').write_text(sg8g.render_nginx(('phpmyadmin', 'pma.prive')))
            temps = ''.join('{}_temp_path TMP;\n'.format(kind) for kind in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
            (tmp / 'main.conf').write_text((
                'pid TMP/nginx.pid; error_log TMP/error.log; events {}\nhttp { access_log off;\n' + temps
                + 'server { listen 127.0.0.1:18399;\nlocation / { return 200; }\nlocation /error/ { alias TMP/; }\n'
                'include TMP/pma.inc;\ninclude TMP/nginx.conf_*;\n} }\n').replace('TMP', str(tmp)))
            result = subprocess.run(['nginx', '-t', '-c', str(tmp / 'main.conf'), '-p', str(tmp)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(0, result.returncode, result.stderr)


if __name__ == '__main__':
    unittest.main()
