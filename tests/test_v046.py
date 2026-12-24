# SPDX-License-Identifier: GPL-3.0-or-later
"""Contrôles de la journalisation de l'IP source réelle."""
import sys
import tempfile
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'app'))
import sg8g


class TestRealClientIP(unittest.TestCase):
    def check(self, content, modules='remoteip_module (shared)'):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'remoteip.conf'
            path.write_text(content, encoding='utf-8')
            return sg8g.client_ip_diagnostic(modules, path)

    def test_proxy_hestiacp_valide(self):
        d = self.check('''<IfModule mod_remoteip.c>
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 127.0.0.1
RemoteIPInternalProxy 9.9.9.9
</IfModule>''')
        self.assertEqual('configure', d['status'])
        self.assertEqual('X-Real-IP', d['header'])
        self.assertTrue(d['trusted_proxy_configured'])

    def test_absence_mod_remoteip(self):
        d = self.check('RemoteIPHeader X-Real-IP\nRemoteIPInternalProxy 127.0.0.1', 'rewrite_module')
        self.assertEqual('attention', d['status'])

    def test_en_tete_sans_proxy_fiable(self):
        d = self.check('RemoteIPHeader X-Real-IP')
        self.assertEqual('attention', d['status'])

    def test_refus_confiance_trop_large(self):
        d = self.check('RemoteIPHeader X-Real-IP\nRemoteIPInternalProxy 0.0.0.0/0')
        self.assertEqual('attention', d['status'])
        self.assertIn('trop large', d['message'])

    def test_commentaires_ignores(self):
        d = self.check('# RemoteIPHeader X-Real-IP\n# RemoteIPInternalProxy 127.0.0.1')
        self.assertEqual('', d['header'])
        self.assertFalse(d['trusted_proxy_configured'])

    def test_en_tete_non_standard(self):
        d = self.check('RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxy 127.0.0.1')
        self.assertEqual('verification', d['status'])

    def test_log_format_rappelle_usage_percent_a(self):
        source=(ROOT/'app/sg8g.py').read_text()
        self.assertIn('%a|%<{SG_RULE}e', source)
        self.assertNotIn('%{X-Forwarded-For}i', source)
        self.assertNotIn('%{X-Real-IP}i', source)

    def test_interface_nom_ipp_visiteur(self):
        source=(ROOT/'panel/view.php').read_text()
        self.assertIn('<th>IP visiteur</th>', source)
        self.assertIn('<dt>IP du visiteur</dt>', source)
        self.assertIn('client_ip', source)


if __name__ == '__main__':
    unittest.main()


class TestApacheRemoteIP(unittest.TestCase):
    """Le module Apache doit utiliser une IP cliente de proxy approuvé uniquement."""

    @unittest.skipUnless(Path('/usr/lib/apache2/modules/mod_remoteip.so').is_file(), 'mod_remoteip indisponible')
    def test_ip_cliente_trusted_proxy_and_untrusted_header(self):
        import shutil
        import subprocess
        import time
        import urllib.request
        import urllib.error
        apache=shutil.which('apache2')
        if not apache:
            self.skipTest('Apache indisponible')
        rules=(ROOT/'app/8g.rules').read_text()
        for port, trusted, expected_ip in ((18216, '127.0.0.1', '198.51.100.42'),
                                           (18217, '127.0.0.2', '127.0.0.1')):
            with self.subTest(trusted=trusted), tempfile.TemporaryDirectory(prefix='sg8g-realip-') as d:
                directory=Path(d);directory.chmod(0o755)
                doc=directory/'www';doc.mkdir()
                (doc/'index.html').write_text('OK')
                old=sg8g.LOG
                sg8g.LOG=directory/'blocked.log'
                try:
                    rendered=sg8g.render(rules, list(sg8g.DEFAULT_OPTIONS),
                                         excluded_groups=['URI'], skipped_rules=[])
                finally:
                    sg8g.LOG=old
                config=directory/'httpd.conf'
                config.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{port}
PidFile "{directory}/httpd.pid"
ErrorLog "{directory}/error.log"
LogLevel warn
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
LoadModule remoteip_module /usr/lib/apache2/modules/mod_remoteip.so
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy {trusted}
User www-data
Group www-data
<VirtualHost 127.0.0.1:{port}>
ServerName localhost
DocumentRoot "{doc}"
<Directory "{doc}">
Require all granted
</Directory>
{rendered}
</VirtualHost>
''')
                chk=subprocess.run([apache,'-t','-f',str(config)],capture_output=True,text=True)
                self.assertEqual(chk.returncode,0,chk.stderr)
                proc=subprocess.Popen([apache,'-X','-f',str(config)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    url=f'http://127.0.0.1:{port}/xmlrpc.php'
                    req=urllib.request.Request(url,headers={'X-Real-IP':'198.51.100.42'})
                    status=None
                    for _ in range(30):
                        try:
                            urllib.request.urlopen(req,timeout=2)
                        except urllib.error.HTTPError as ex:
                            status=ex.code
                            break
                        except OSError:
                            time.sleep(.1)
                    self.assertEqual(status,403)
                    for _ in range(20):
                        if (directory/'blocked.log').is_file() and (directory/'blocked.log').stat().st_size:
                            break
                        time.sleep(.1)
                    content=(directory/'blocked.log').read_text()
                    entry=sg8g.decode_log_line(content.strip().splitlines()[-1])
                    self.assertEqual(entry[3],expected_ip,content)
                    self.assertEqual(entry[4],'SG-WP-XMLRPC')
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)
