# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.22 : activité par domaine et nouvelles protections (WordPress en sous-dossier,
liste des comptes REST, sondes d'autres plateformes, fichiers de développement, User-Agent absent)."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg8g
from test_stats import NOW, line

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')


def conditions(conf, ident):
    """Conditions de la règle « ident » telles qu'écrites dans la configuration générée."""
    # render() ajoute E=SG_MATCH:%0 ; extra_options() seul ne l'a pas encore.
    before = re.split(r'\nRewriteRule \^ - \[F,L,E=SG_RULE:' + re.escape(ident) + r'(?:,E=SG_MATCH:%0)?\]', conf)[0].split('\n')
    out = []
    for text in reversed(before):
        if not text.startswith('RewriteCond '):
            break
        out.insert(0, text)
    return out


def pattern(cond):
    return re.match(r'RewriteCond %\{[A-Z_]+\} (.*?)( \[[A-Z,]+\])?$', cond).group(1)


class StatsParDomaine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / 'blocked.log'
        self.patches = [patch.object(sg8g, 'LOG', self.log),
                        patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules')]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.tmp.cleanup()

    def test_filtre_domaine(self):
        self.log.write_text(''.join([line(90, domain='b.test', ip='198.51.100.7', rule='SG-LEAK'), line(30),
                                     line(5, ip='198.51.100.9'), line(1, domain='b.test')]))
        tous = sg8g.log_stats(24, NOW)
        site = sg8g.log_stats(24, NOW, domain='a.test')
        self.assertEqual(4, tous['total'])
        self.assertEqual((2, 2, 1), (site['total'], site['unique_ips'], site['unique_rules']))
        self.assertEqual({'a.test': 2}, site['domains'])
        self.assertEqual(2, sum(site['hourly']))
        with self.assertRaises(ValueError):
            sg8g.log_stats(24, NOW, domain='../etc')

    def test_cli(self):
        out = subprocess.run([sys.executable, '-I', str(ROOT / 'app' / 'sg8g.py'), 'stats', '--help'],
                             capture_output=True, text=True)
        self.assertIn('--domain', out.stdout)


class NouvellesRegles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS), skipped_rules=sg8g.DEFAULT_SKIP_RULES)

    def hit(self, ident, uri):
        return bool(re.search(pattern(conditions(self.conf, ident)[-1]), uri, re.I))

    def test_wordpress_en_sous_dossier(self):
        for ident, uri in (('SG-WP-XMLRPC', '/blog/xmlrpc.php'), ('SG-WP-INSTALL', '/wordpress/wp-admin/setup-config.php'),
                           ('SG-WP-UPLOAD', '/blog/wp-content/uploads/x.php'), ('SG-WP-PRIVATE', '/blog/wp-content/updraft/a.zip')):
            self.assertTrue(self.hit(ident, uri), uri)
        self.assertFalse(self.hit('SG-WP-XMLRPC', '/blog/xmlrpc-guide/'))

    def test_comptes_rest_sans_session(self):
        conds = conditions(self.conf, 'SG-WP-USERS')
        self.assertEqual('RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]', conds[2])
        self.assertTrue(conds[0].endswith('[NC,OR]'))
        uri, query = pattern(conds[0]), re.search(r'=~ m#(.*)#i"$', conds[1]).group(1)
        self.assertTrue(re.search(uri, '/wp-json/wp/v2/users/1', re.I))
        self.assertFalse(re.search(uri, '/wp-json/wp/v2/users-guide', re.I))
        # V0.4.46 : paramètre lu décodé.
        for q in ('rest_route=/wp/v2/users', 'rest_route=%2Fwp%2Fv2%2Fusers%2F1', 'a=1&rest_route=/wp/v2/users&b=2'):
            self.assertTrue(re.search(query, q, re.I), q)
        self.assertFalse(re.search(query, 'rest_route=/wp/v2/posts', re.I))

    def test_empreinte_version(self):
        for uri in ('/readme.html', '/wp/wp-includes/wlwmanifest.xml'):
            self.assertTrue(self.hit('SG-WP-INFO', uri), uri)
        self.assertFalse(self.hit('SG-WP-INFO', '/docs/readme.html'))

    def test_sondes_autres_plateformes(self):
        for uri in ('/actuator/env', '/solr/admin/info/system', '/manager/html', '/jenkins/script', '/boaform/admin/formLogin',
                    '/GponForm/diag_Form', '/+CSCOE+/logon.html', '/_ignition/execute-solution', '/_profiler/phpinfo',
                    '/app_dev.php/_profiler/', '/nacos/v1/auth/users'):
            self.assertTrue(self.hit('SG-PLATFORM', uri), uri)
        for uri in ('/actuator/', '/jenkins/', '/manager/', '/_profiler/', '/solr-panneau/', '/blog/actuator/env'):
            self.assertFalse(self.hit('SG-PLATFORM', uri), uri)

    def test_fichiers_de_developpement(self):
        for uri in ('/.bash_history', '/.mysql_history', '/.npmrc', '/.pgpass', '/Dockerfile', '/app/Dockerfile'):
            self.assertTrue(self.hit('SG-LEAK', uri), uri)
        self.assertFalse(self.hit('SG-LEAK', '/dockerfile-guide/'))

    def test_user_agent_vide_facultatif(self):
        self.assertNotIn('empty_ua', sg8g.DEFAULT_OPTIONS)
        self.assertNotIn('SG-EMPTY-UA', self.conf)
        conds = conditions(sg8g.extra_options(['empty_ua']), 'SG-EMPTY-UA')
        ua = pattern(conds[0])
        self.assertTrue(re.search(ua, '') and re.search(ua, '-'))
        self.assertFalse(re.search(ua, 'curl/8.5.0'))

    def test_qs039_remplacee_par_sg_rce(self):
        self.assertIn('8G-QS-039', sg8g.DEFAULT_SKIP_RULES)
        rce = sg8g.slash_or_2f(dict(sg8g.SG_INJECTIONS)['SG-RCE'])
        for q in ('cmd=wget+http://x/a.sh', 'c=phpinfo', 'c=phpinfo()', 'pass=shell', 'q=sp_executesql', 'u=wp_insert_user'):
            self.assertRegex(q, '(?i)' + rce, q)
        # Jeton de paiement réel bloqué par 8G-QS-039 (« wget » au milieu) : servi désormais.
        for q in ('signature=HHTMvEyDvAipA2sQ_NQSyu2nTxEHOAvBkLhnNnmoAe_i5H3GrByCaV69s3M9wGEtl4-CjVL2jBwdActFHLsZMw==',
                  's=wgetter', 'q=comment+utiliser+wget'):
            self.assertNotRegex(q, '(?i)' + rce, q)

    def test_auto_ban_et_catalogue(self):
        autoban = (ROOT / 'panel' / 'autoban.php').read_text(encoding='utf-8')
        self.assertIn('|SG-PLATFORM|SG-PATH|SG-HEADERS|SG-WEBSHELL|SG-TRAP)', autoban)
        self.assertNotIn('SG-WP-USERS', autoban)
        ids = {r['id'] for r in sg8g.rules_catalogue(RAW)}
        self.assertTrue({'SG-PLATFORM', 'SG-WP-USERS', 'SG-WP-INFO', 'SG-EMPTY-UA'} <= ids)


@unittest.skipUnless(shutil.which('php'), 'PHP absent')
class ActiviteParDomaine(unittest.TestCase):
    def render(self, scope, domains=2):
        selected = {'user': 'admin', 'domain': 'exemple.fr', 'active': True, 'options': ['data_leak'],
                    'skip': [], 'skip_rules': [], 'exceptions': []}
        others = [dict(selected, domain='autre%d.fr' % i, user='client') for i in range(domains - 1)]
        php = r'''<?php
        function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
        $d = json_decode(file_get_contents('php://stdin'), true);
        $_SESSION=['token'=>'jeton']; $sgEngine=['ready'=>true,'signature_count'=>121,'version'=>'1.5'];
        $sgAdmin=true; $sgVersion='0.4.22'; $sgOptions=['data_leak'=>'x']; $sgDefaults=['data_leak'];
        $sgGroups=[]; $sgCatalogue=[]; $sgRecommendedSkipped=[];
        $sgSelected=$d['selected']; $sgAll=$d['all']; $sgLookup=[];
        foreach ($sgAll as $x) { $sgLookup[$x['user'].'/'.$x['domain']]=$x; }
        $sgTab='activity'; $sgScope=$d['scope']; $sgError=''; $sgSuccess=''; $sgDiagnostic=[]; $sgDark=false;
        $sgStats=['total'=>7,'unique_ips'=>3,'unique_rules'=>2,'domains'=>['autre0.fr'=>5,'exemple.fr'=>2],'hourly'=>array_fill(0,24,0),'top'=>[]];
        $sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=''; $sgFilterRule=''; $sgFilterSince=''; $sgFilterUntil='';
        $sgEvents=[['date'=>'2026-12-07T10:00:00+0100','domaine'=>'exemple.fr','ip'=>'203.0.113.5','methode'=>'GET','url'=>'/.env','regle'=>'SG-LEAK','nom'=>'Secrets']];
        require '__VIEW__';
        '''.replace('__VIEW__', str(ROOT / 'panel' / 'view.php'))
        data = {'selected': selected, 'all': [selected] + others, 'scope': scope}
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / 'render.php'
            script.write_text(php, encoding='utf-8')
            result = subprocess.run(['php', str(script)], input=json.dumps(data), capture_output=True, text=True, timeout=10)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout

    def test_vue_du_domaine(self):
        html = self.render('site')
        self.assertIn('aria-label="Portée de l\'activité"', html)
        self.assertRegex(html, r'<a href="[^"]*tab=activity"\s*aria-current="page">')
        self.assertIn('Blocages par heure<span class="sgw-sr">, exemple.fr', html)
        self.assertNotIn('id="filter-domain"', html)
        self.assertNotIn('<th>Domaine</th>', html)
        self.assertNotIn('Domaines les plus ciblés', html)

    def test_vue_globale(self):
        html = self.render('all')
        self.assertIn('Blocages par heure<span class="sgw-sr">, tous domaines', html)
        self.assertIn('id="filter-domain"', html)
        self.assertIn('<th>Domaine</th>', html)
        self.assertIn('name="scope" value="all"', html)
        self.assertIn('Domaines les plus ciblés', html)
        self.assertLess(html.index('autre0.fr <small>client'), html.index('exemple.fr <small>admin'))

    def test_un_seul_domaine_sans_selecteur(self):
        html = self.render('site', domains=1)
        self.assertNotIn('Portée de l\'activité', html)


if __name__ == '__main__':
    unittest.main()
