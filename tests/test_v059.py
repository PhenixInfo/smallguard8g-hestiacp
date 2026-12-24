# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.20 : raccourcis HestiaCP (Web > domaines, édition) et inventaire limité à un compte."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

PHP = shutil.which('php')


def run_hook(path, user='admin', look='', states=None):
    """Exécute le crochet menu.php avec une session HestiaCP et un pont simulés."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        calls = tmp / 'calls.log'
        bridge = tmp / 'v-smallguard8g'
        payload = json.dumps(states if states is not None else [])
        bridge.write_text(f"#!/bin/sh\necho \"$@\" >> {calls}\ncat <<'JSON'\n{payload}\nJSON\n")
        bridge.chmod(0o755)
        script = tmp / 'run.php'
        script.write_text(f"""<?php
define('HESTIA_CMD', '{tmp}/');
$_SESSION = ['userContext' => 'admin', 'look' => {json.dumps(look)}, 'user' => {json.dumps(user)}, 'ROOT_USER' => {json.dumps(user)}];
$_SERVER['REQUEST_URI'] = {json.dumps(path)};
require '{ROOT / 'panel' / 'menu.php'}';
""")
        result = subprocess.run([PHP, '-d', 'display_errors=0', str(script)], capture_output=True, text=True, timeout=10)
        return result.stdout, (calls.read_text() if calls.exists() else '')


@unittest.skipUnless(PHP, 'PHP absent')
class Crochet(unittest.TestCase):
    STATES = [
        {'user': 'admin', 'domain': 'exemple.fr', 'active': True, 'needs_reapply': False},
        {'user': 'admin', 'domain': 'blog.exemple.fr', 'active': True, 'needs_reapply': True},
        {'user': 'admin', 'domain': 'neuf.fr', 'active': False, 'needs_reapply': False},
    ]

    def test_etats_sur_la_liste_web(self):
        html, calls = run_hook('/list/web/', states=self.STATES)
        self.assertIn('menu.js', html)
        raw = re.search(r'<script type="application/json" id="sg8g-states">(.*?)</script>', html).group(1)
        self.assertEqual({'exemple.fr': 'ok', 'blog.exemple.fr': 'pending', 'neuf.fr': 'off'}, json.loads(raw))
        self.assertEqual('domains --user admin', calls.strip())

    def test_edition_avec_parametres(self):
        _, calls = run_hook('/edit/web/?domain=exemple.fr&token=x', states=self.STATES)
        self.assertEqual('domains --user admin', calls.strip())

    def test_aucun_appel_ailleurs(self):
        for path in ('/list/user/', '/list/web-log/', '/plugins/smallguard8g/', '/list/webapps/'):
            html, calls = run_hook(path, states=self.STATES)
            self.assertEqual('', calls, path)
            self.assertNotIn('sg8g-states', html, path)

    def test_contexte_non_admin(self):
        html, calls = run_hook('/list/web/', look='client1', states=self.STATES)
        self.assertEqual('', html.strip())
        self.assertEqual('', calls)

    def test_json_echappe(self):
        html, _ = run_hook('/list/web/', states=[{'domain': '</script><b>x', 'active': True}])
        self.assertNotIn('</script><b>', html)


class Inventaire(unittest.TestCase):
    def test_compte_unique(self):
        calls = []
        sg8g.hestia_web_domains.cache_clear()
        self.addCleanup(sg8g.hestia_web_domains.cache_clear)

        def fake_run(cmd, *args, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, json.dumps({'exemple.fr': {}}), '')
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sg8g, 'run', fake_run), mock.patch.object(sg8g, 'root_required', lambda: None), \
                mock.patch.object(sg8g, 'Path', side_effect=lambda *a: Path(tmp, *[str(x).lstrip('/') for x in a])):
            (Path(tmp) / 'home/admin/conf/web/exemple.fr').mkdir(parents=True)
            found = sg8g.domain_list('admin')
        self.assertEqual([['/usr/local/hestia/bin/v-list-web-domains', 'admin', 'json']], calls)
        self.assertEqual(['exemple.fr'], [d['domain'] for d in found])

    def test_compte_invalide(self):
        with mock.patch.object(sg8g, 'root_required', lambda: None):
            with self.assertRaises(ValueError):
                sg8g.domain_list('../root')


class ScriptMenu(unittest.TestCase):
    def test_raccourcis_surs(self):
        js = (ROOT / 'panel' / 'menu.js').read_text(encoding='utf-8')
        self.assertNotIn('innerHTML', js)
        self.assertIn("path !== '/list/web/' && path !== '/edit/web/'", js)
        self.assertIn('DOMAIN.test(domain)', js)
        self.assertIn("new URLSearchParams({ domain, tab: 'protection' })", js)

    def test_panneau_accepte_domain_seul(self):
        index = (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8')
        self.assertIn("if ($sgOwner === '' && $sgDomain !== '' && !isset($sgLookup[$_SESSION['user'] . '/' . $sgDomain]))", index)



IP4 = r'(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)'


def autoban_steps():
    """Scripts de la page Auto-Ban, rendus par PHP comme dans le panneau."""
    code = ('$sgAdmin=true; function sg8gEscape($v){return htmlspecialchars((string)$v);} ob_start(); '
            'require "' + str(ROOT / 'panel' / 'autoban.php') + '"; ob_end_clean(); echo json_encode($sgAbSteps);')
    out = subprocess.run([PHP, '-r', code], capture_output=True, text=True, timeout=10, check=True).stdout
    return {s['id']: s['script'] for s in json.loads(out)}


def failregexes(script):
    """failregex d'un filtre Fail2ban, avec <IP4> remplacé comme le fait Fail2ban."""
    block = script.split('failregex =', 1)[1].split('ignoreregex', 1)[0]
    return [re.compile(line.strip().replace('<IP4>', IP4)) for line in block.strip().split('\n') if line.strip()]


def filter_regexes(script):
    """failregex et ignoreregex lus comme Fail2ban : ConfigParser, interpolation %(...)s et %% compris."""
    import configparser
    text = script.split(">/dev/null <<'EOF'\n", 1)[1].split('\nEOF', 1)[0]
    parser = configparser.ConfigParser(interpolation=configparser.BasicInterpolation())
    parser.read_string(text)
    out = []
    for key in ('failregex', 'ignoreregex'):
        lines = parser.get('Definition', key).strip().split('\n')
        out.append([re.compile(l.strip().replace('<IP4>', IP4)) for l in lines if l.strip()])
    return out


def matches(regexes, line, date):
    """Fail2ban retire la date trouvée avant d'appliquer failregex : les deux formes doivent concorder."""
    return {any(r.search(v) for r in regexes) for v in (line, re.sub(date, '', line, count=1))}


@unittest.skipUnless(PHP, 'PHP absent')
class AutoBan(unittest.TestCase):
    ISO = r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4}'
    APACHE = r'(?<=\[)\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}(?=\])'

    def setUp(self):
        self.steps = autoban_steps()

    def test_signatures_bannies(self):
        regexes = failregexes(self.steps['filtre'])
        line = 'SG8G|2026-11-23T16:36:07+0100|a.test|203.0.113.5|{}|-|-|GET|/x|403'
        for rule in ('SG-SQLI', 'SG-RCE', 'SG-PHP', 'SG-WRAPPER', 'SG-SCANNER', 'SG-LEAK', 'SG-WP-INSTALL', 'SG-SSRF'):
            self.assertEqual({True}, matches(regexes, line.format(rule), self.ISO), rule)
        # Jamais sur 8G (faux positifs connus), XSS ni encodage : texte saisi par des visiteurs.
        for rule in ('8G-QS-030', '8G-URI-056', 'SG-XSS', 'SG-ENCODING', 'SG-AI-BOT', 'SG-HOST'):
            self.assertEqual({False}, matches(regexes, line.format(rule), self.ISO), rule)
        self.assertEqual({False}, matches(regexes, line.format('SG-SQLI').replace('203.0.113.5', '2001:db8::1'), self.ISO))

    def test_force_brute_connexions(self):
        regexes = failregexes(self.steps['connexion'])
        base = '203.0.113.9 - - [23/Nov/2026:20:30:01 +0100] "{} HTTP/1.1" {} 88 "-" "Mozilla/5.0"'
        cases = [
            ('POST /wp-login.php', 200, True), ('POST /wp-login.php?action=lostpassword', 200, True),
            ('POST /wp-login.php', 302, False), ('GET /wp-login.php', 200, False),
            ('POST /admin123abc/index.php?rand=1732390201', 200, True),
            ('POST /admin123abc/index.php?controller=AdminLogin&token=x', 200, True),
            ('POST /admin123abc/index.php?controller=AdminProducts&token=x', 200, False),
            ('POST /contact/', 200, False),
        ]
        for request, status, expected in cases:
            with self.subTest(request=request, status=status):
                self.assertEqual({expected}, matches(regexes, base.format(request, status), self.APACHE))
        trap = '203.0.113.9 - - [23/Nov/2026:20:30:01 +0100] "GET /x HTTP/1.1" 404 1 "-" "POST /wp-login.php HTTP/1.1\\" 200 "'
        self.assertEqual({False}, matches(regexes, trap, self.APACHE))

    def test_paranoiaque(self):
        script = self.steps['paranoiaque']
        regexes, ignores = filter_regexes(script)
        base = '203.0.113.9 {} [23/Nov/2026:20:30:01 +0100] "{} HTTP/{}" {} 88 "-" "{}"'

        def banned(request, status=403, user='- -', version='1.1', ua='Mozilla/5.0'):
            line = base.format(user, request, version, status, ua)
            hit = matches(regexes, line, self.APACHE)
            skip = matches(ignores, line, self.APACHE)
            self.assertEqual(1, len(hit)); self.assertEqual(1, len(skip))  # avec ou sans la date : même verdict
            return hit == {True} and skip == {False}

        self.assertTrue(banned('GET /.env'))
        self.assertTrue(banned('GET /?id=1+UNION+SELECT+1', version='2.0'))
        self.assertTrue(banned('PROPFIND /'))
        self.assertTrue(banned('POST /xmlrpc.php', user='- jean'))
        self.assertTrue(banned('GET /wp-json/wp/v2/users'))
        self.assertTrue(banned('GET /?rest_route=/wp/v2/users'))
        self.assertFalse(banned('GET /', status=503))
        self.assertFalse(banned('GET /', status=200))
        self.assertFalse(banned('POST /wp-admin/admin-ajax.php'))
        self.assertFalse(banned('GET /wp-json/wc-admin/options?options=x'))
        self.assertFalse(banned('GET /?rest_route=/wc/v3/orders'))
        # Requêtes WordPress ordinaires : toujours ignorées.
        for request in ('GET /wp-admin/admin-ajax.php?action=heartbeat&_nonce=ab12',
                        'GET /wp-json/wc/store/v1/cart?_locale=user',
                        'GET /wp-json/wp/v2/pages?context=edit&_fields=id%2Ctitle&per_page=100',
                        'GET /?rest_route=/wc/v3/orders&filter[status]=processing',
                        'POST /wp-json/contact-form-7/v1/contact-forms/12/feedback',
                        'GET /wp-json/wp/v2/posts?search=caf%C3%A9+cr%C3%A8me&lang=fr',
                        'GET /wp-json/oembed/1.0/embed?url=https%3A%2F%2Fexemple.fr%2Fpage%2F'):
            self.assertFalse(banned(request), request)
        # Chemins que WordPress ou Apache réécrivent, attaques collées à une exception : comptés.
        for request in ('GET /wp-json/../.env', 'GET /wp-json/%2e%2e/.env', 'GET /wp-json/%2E%2E/wp-config.php',
                        'GET /wp-admin/admin-ajax.php/../../wp-config.php',
                        'GET /wp-json/x?id=1%27%20or%201=1', 'GET /wp-json/x?id=1%20UNION%20SELECT%201',
                        'GET /?rest_route=/x&q=%3Cscript%3E', 'GET /wp-admin/admin-ajax.php?f=/etc/passwd',
                        'GET /wp-admin/admin-ajax.php?a=php://filter', 'GET /wp-json/x?cmd=;id',
                        'GET /wp-json/x?a=$(id)', 'GET /wp-json/x?a=%60id%60', 'GET /wp-json/x?s=sleep%285%29',
                        'GET /wp-json/WP/V2/USERS', 'GET /wp-json//wp/v2/users', 'GET /?rest_route=/WP/v2/users/1',
                        'GET /wp-json/x?f=%00', 'GET /wp-json/x?a=b%7Cid'):
            self.assertTrue(banned(request), request)
        # Un User-Agent ou un Referer forgé ne déclenche pas l'exception WordPress : Apache
        # y échappe les guillemets (\\"), l'attaquant reste compté.
        for ua in ('x\\" \\"GET /wp-admin/admin-ajax.php HTTP/1.1\\" 403 ',
                   '\\"GET /wp-json/x HTTP/1.1\\" 403',
                   '\\"GET /?rest_route=/x HTTP/2.0\\" 403 1 \\"'):
            self.assertTrue(banned('GET /.env', ua=ua), ua)
        self.assertIn('enabled = false', script)
        self.assertIn('action = smallguard8g[name=SG8GPARA]', script)
        self.assertNotIn('503', script.split('failregex', 1)[1].split('ignoreregex', 1)[0])

    def test_jails_desactivees_et_chaines_distinctes(self):
        self.assertIn('enabled = false', self.steps['jail'])
        self.assertIn('enabled = false', self.steps['connexion'])
        self.assertIn('action = smallguard8g[name=SG8GLOGIN]', self.steps['connexion'])
        self.assertIn('logpath = /var/log/apache2/domains/*.log', self.steps['connexion'])


if __name__ == '__main__':
    unittest.main()
