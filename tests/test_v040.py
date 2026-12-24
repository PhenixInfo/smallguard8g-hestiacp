# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests spécifiques à la V0.4.0 : profils, injection de directives et exceptions."""
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import sg8g

SOURCE = (Path(__file__).resolve().parents[1]/'app/8g.rules').read_text()

class TestV040(unittest.TestCase):
    def test_nombre_et_reglages_uniques(self):
        self.assertEqual(121,len(sg8g.compiled_rules(SOURCE)[0]))
        generated=sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),skipped_rules=sg8g.DEFAULT_SKIP_RULES)
        self.assertNotIn('SG_RULE:8G-UA-003',generated)
        self.assertNotIn('SG_RULE:8G-RH-001',generated)
        self.assertIn('SG_RULE:8G-QS-001',generated)
        self.assertIn('SG8G_SKIP_RULES=8G-QS-019,8G-QS-039,8G-RH-001,8G-UA-003',generated)
        self.assertNotIn('SG_RULE:8G-COOKIE-001', generated)
        self.assertNotIn('SG8G_PROFILE', generated)
        for ident in ('SG-PS-UPLOAD','SG-PS-PRIVATE','SG-WP-XMLRPC','SG-WP-PRIVATE','SG-WP-INSTALL'):
            self.assertIn('SG_RULE:'+ident,generated)
        sans_cms=sg8g.render(SOURCE,[o for o in sg8g.DEFAULT_OPTIONS if o!='cms'])
        self.assertNotIn('SG-PS-PRIVATE',sans_cms)
        self.assertNotIn('SG-WP-PRIVATE',sans_cms)

    def test_exceptions_ciblees_et_serialisation(self):
        exception={'rule':'8G-UA-003','method':'GET','path':'/test/a.html'}
        conf=sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),exceptions=[exception])
        self.assertIn('RewriteCond %{REQUEST_URI} ^/test/a\\.html$ [NC]',conf)
        self.assertIn('RewriteCond %{REQUEST_METHOD} ^GET$ [NC]',conf)
        self.assertIn('RewriteCond %{ENV:SG_EX_8G_UA_003} !^1$',conf)
        encoded=next(line.split('=',1)[1] for line in conf.splitlines() if line.startswith('# SG8G_EXCEPTIONS='))
        self.assertEqual([exception],json.loads(base64.urlsafe_b64decode(encoded).decode()))
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            for name in ('apache2.conf_smallguard8g','apache2.ssl.conf_smallguard8g'):
                (folder/name).write_text(conf)
            with patch.object(sg8g,'RULES',Path(__file__).resolve().parents[1]/'app/8g.rules'):
                info=sg8g.config_info(folder)
            self.assertTrue(info['active'])
            self.assertEqual([exception],info['exceptions'])

    def test_validation_anti_injection(self):
        bad=['/','//etc','/../etc','/a/./b','/file?query=1','/a\\nb','/a#b',
             '/a".html','/%2fetc','/x%5Cy','/a;sed', '/'+ 'a'*300]
        for path in bad:
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),
                                exceptions=[{'rule':'8G-UA-003','method':'GET','path':path}])
        for rule in ['../etc','8G-UA-999','SG-AUTO-PWN','8G-UA-003\\nInclude /tmp/x']:
            with self.subTest(rule=rule):
                with self.assertRaises(ValueError):
                    sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),skipped_rules=[rule])
        with self.assertRaises(ValueError):
            sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS)+['wp_xmlrpc'])
        with self.assertRaises(ValueError):
            sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),exceptions=[{'rule':'8G-UA-003','method':'TRACE','path':'/test'}])
        with self.assertRaises(ValueError):
            sg8g.render(SOURCE,list(sg8g.DEFAULT_OPTIONS),exceptions=[{'rule':'8G-UA-003','method':'*','path':'/x'}]*25)

    def test_host_strict_requires_known_host(self):
        with self.assertRaises(ValueError):
            sg8g.render(SOURCE,['host_strict'])
        conf=sg8g.render(SOURCE,['host_strict'],hosts=('example.fr','www.example.fr'))
        self.assertIn('RewriteCond %{HTTP_HOST} !^(?:example\\.fr|www\\.example\\.fr)(?::[0-9]{1,5})?$ [NC]',conf)
        self.assertNotIn('attacker\\.example',conf)

    def test_hestia_alias_stricts(self):
        from types import SimpleNamespace
        sg8g.hestia_web_domains.cache_clear()
        self.addCleanup(sg8g.hestia_web_domains.cache_clear)
        with patch.object(sg8g, 'run', return_value=SimpleNamespace(returncode=0,
            stdout=json.dumps({'example.fr':{'ALIAS':'www.example.fr, boutique.example.fr'}}))):
            self.assertEqual(('boutique.example.fr','example.fr','www.example.fr'),
                             sg8g.hestia_hosts('example', 'example.fr'))
        sg8g.hestia_web_domains.cache_clear()
        with patch.object(sg8g, 'run', return_value=SimpleNamespace(returncode=0,
            stdout=json.dumps({'example.fr':{'ALIAS':'www.example.fr\\nRewriteRule'}}))):
            with self.assertRaises(ValueError):
                sg8g.hestia_hosts('example', 'example.fr')

    def test_pas_de_fichiers_php_preload(self):
        root=Path(__file__).resolve().parents[1]
        for f in root.rglob('*'):
            if f.is_file() and f.suffix in ('.php','.py','.sh') and 'tests' not in f.parts:
                contents=f.read_text()
                self.assertNotIn('auto_prepend_file',contents) if f.suffix=='.py' else None

if __name__=='__main__':unittest.main()
