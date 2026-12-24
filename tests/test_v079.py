# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.46 : failles WordPress, PrestaShop et OWASP CRS de 2026, sur Apache réel ; trafic légitime voisin."""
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

PORT = 18246
MODULES = '/usr/lib/apache2/modules/mod_'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36'
ATTACKS = ['/wp-content/upgrade/wordpress-6.9.11/setup-config.php',
 '/wp-content/upgrade/wordpress-7.1.4-AbC/wordpress/wp-admin/setup-config.php?step=2',
 '/wp-content/upgrade/',
 '/wp-json/batch/v1',
 '/index.php/wp-json/batch/v1/',
 '/?rest_route=/batch/v1',
 '/?rest_route=%2F%62atch%2Fv1',
 '/?rest_route=/wp/v2/%75sers',
 '/wp-content/wp-media-a1b2.php',
 '/wp-content/wp-rocket-config/wp-media-a1.php',
 '/wp-content/uploads/wp-media-a1.php',
 '/wp-content/languages/x.php',
 '/module/litespeedcache/esi?pd=%7B%22pt%22%3A%22w%22%7D',
 '/fr/module/litespeedcache/esi?pd=x',
 '/index.php?fc=module&module=litespeedcache&controller=esi&pd=x',
 '/admin123/index.php/_profiler/open',
 '/admin-api/_wdt/abc',
 '/admin-api/_profiler/',
 '/modules/revsliderprestashop/ajax.php?action=x',
 '/img/p/1/x.php',
 '/modules/ps_banner/img/x.php',
 '/modules/foo/views/img/shell.php',
 '/modules/foo/uploads/a/b.phtml',
 '/2-home?q=Prix-%E2%82%AC-O%3A8%3A%22Foo%5CBar2%22%3A1%3A%7Bs%3A1%3A%22a%22%3Bi%3A1%3B%7D',
 '/?x=C%3A11%3A%22ArrayObject%22%3A21%3A%7Bx%3Ai%3A0%3Ba%3A0%3A%7B%7D%7D',
 '/?a=%7B%7Bconfig%28%29%7D%7D',
 '/?a=%7B%7B%5B%27id%27%5D%7Cfilter%28%27system%27%29%7D%7D',
 '/?a=string%3A%7B%24smarty.version%7D',
 '/?a=%7B%24smarty.template_object%7D',
 '/?a=%3C%23assign%20ex%3D%22freemarker.template.utility.Execute%22%3Fnew%28%29%3E',
 '/?a=%23set%28%24x%3D%24y.getClass%28%29%29',
 '/?a=%23%7B7%2A7%7D',
 "/product/1'%20UNION%20SELECT%201,2--%20-",
 '/product/1%20and%20sleep(5)',
 "/p/1'%20or%20'1'='1",
 '/search/%3Csvg%20onload=alert(1)%3E',
 '/run/x;id;',
 '/run/$(whoami)',
 '/run/x%7Ccat%20/etc/passwd',
 '/a/%3C?php',
 '/a/%7B%7B7*7%7D%7D',
 '/.claude/settings.json',
 '/.claude.json',
 '/.cursor/mcp.json',
 '/.s3cfg',
 '/.git-credentials',
 '/.my.cnf',
 '/.mylogin.cnf',
 '/.ftpconfig',
 '/.remote-sync.json',
 '/sftp.json',
 '/ftp-sync.json',
 '/secrets.json',
 '/secrets.yml',
 '/secrets.yaml',
 '/terraform.tfstate',
 '/.terraform/x',
 '/.dockerenv',
 '/docker-compose.yml',
 '/docker-compose.prod.yaml',
 '/WS_FTP.log',
 '/.kube/config',
 '/.msmtprc',
 '/.config/gcloud/credentials.db',
 '/npm-debug.log',
 '/yarn-error.log',
 '/symfony.lock',
 '/Gemfile.lock',
 '/bun.lock',
 '/php_errors.log',
 '/.bzr/README',
 '/.hg/x',
 '/.env.production',
 '/.aws/config',
 '/web.config',
 '/.passwd',
 '/.credentials',
 '/.boto',
 '/.python_history',
 '/storage/logs/laravel.log',
 '/.gitlab-ci.yml',
 '/.travis.yml',
 '/.gitconfig',
 '/wp-json/batch/v1?x=1',
 '/modules/revsliderprestashop/rs-plugin/css/captions.php',
 '/index.php?controller=esi&x=1&module=litespeedcache',
 '/?rest%5Froute=//batch/v1']
LEGIT = ['/wp-json/wc/store/v1/batch',
 '/wp-json/wc/v3/products/batch',
 '/wp-json/wp/v2/posts?per_page=10',
 '/?rest_route=/wp/v2/posts',
 '/?rest_route=/wc/store/v1/batch',
 '/wp-json/oembed/1.0/embed?url=https%3A%2F%2Fwww.exemple.fr%2Farticle',
 '/wp-json/batch-editor/v1',
 '/batch/v1',
 '/upgrade/',
 '/wp-content/upgrade-guide.pdf',
 '/wp-content/uploads/2026/12/upgrade.jpg',
 '/wp-content/languages/plugins/x-fr_FR.json',
 '/wp-content/fonts/inter.woff2',
 '/wp-content/wp-rocket-config/',
 '/wp-content/cache/min/1/a.js',
 '/wp-content/uploads/fonts/a.woff2',
 '/wp-admin/admin-ajax.php?action=rocket_beacon',
 '/wp-admin/admin-ajax.php?action=heartbeat',
 '/wp-login.php?redirect_to=https%3A%2F%2Ft.test%2Fwp-admin%2F',
 '/module/ps_shoppingcart/ajax',
 '/module/litespeedcache/',
 '/fr/module/ps_emailalerts/account',
 '/index.php?controller=product&id_product=12&id_product_attribute=0',
 '/index.php?fc=module&module=ps_wirepayment&controller=payment&id_lang=1',
 '/index.php?controller=order-confirmation&id_cart=5&id_module=3&key=abcdef',
 '/modules/revsliderprestashop/rs-plugin/js/a.js',
 '/modules/revsliderprestashop/rs-plugin/css/settings.css',
 '/modules/ps_imageslider/images/a.jpg',
 '/2-accueil?q=Prix-%E2%82%AC-10-50%2FCouleur-Noir-Bleu',
 '/2-accueil?q=Taille-S-M-L%5C-XL%2FComposition-Coton%20%28bio%29',
 '/2-accueil?order=product.price.asc&q=Marque-L%27Or%C3%A9al',
 '/recherche?controller=search&s=table%20%28ronde%29%20%26%20chaises',
 '/_profile',
 '/_wdt.html',
 '/profiler/',
 '/mon-profiler/',
 '/_next/static/chunks/app/(shop)/page-abc.js',
 '/_nuxt/entry.js',
 '/?utm_campaign={{campaign.name}}&utm_content={{ad.name}}',
 '/?utm_campaign=%7B%7Bcampaign.name%7D%7D&x=%7B%7Badset.id%7D%7D',
 '/?utm_term={keyword}&gclid=EAIaIQob_-x&matchtype={matchtype}',
 '/?utm_source=x&utm_content=Soldes%20%7Bhiver%7D%20%28jusqu%27%C3%A0%20-50%25%29',
 '/?tpl={lpurl}',
 '/?f=%7B%22type%22%3A%22string%22%2C%22value%22%3A%22a%22%7D',
 '/?filters=%7B%22price%22%3A%7B%22min%22%3A10%2C%22max%22%3A50%7D%2C%22tags%22%3A%5B%22a%28b%29%22%2C%22c%2Ad%22%5D%7D',
 '/?filter=%7B%22schema%22%3A%7B%22type%22%3A%22string%3Aemail%22%7D%2C%22n%22%3A%7B%22a%22%3A1%7D%7D',
 '/?a=a%3A2%3A%7Bi%3A0%3Bs%3A1%3A%22a%22%3Bi%3A1%3Bs%3A1%3A%22b%22%3B%7D',
 '/?c=%231%20%28meilleure%20vente%29%20%2Apromo%2A',
 '/?c=%23set%20de%20table%20%28coton%29',
 '/?s=C%3A12%3A%22note%22',
 '/?s=set%28rouge%29',
 '/?s=string%20guitare%20%7Bfolk%7D',
 '/?math=%7Bx%7D%20%2A%20%7By%7D',
 '/?a=%7B%7B%20user.first_name%20%7D%7D',
 '/?s=prix%20%3C%2050%20%E2%82%AC%20%28HT%29',
 '/?s=c%23+%28.NET%29',
 '/composer-son-menu',
 '/secrets-de-beaute/',
 '/nos-secrets.html',
 '/api/secret-santa',
 '/lock/',
 '/serrure.lock-pro.html',
 '/cursor/',
 '/claude/',
 '/aws/',
 '/azure/',
 '/kube/',
 '/docs/terraform/',
 '/.well-known/acme-challenge/abc',
 '/.well-known/openid-configuration',
 '/.well-known/assetlinks.json',
 '/.well-known/security.txt',
 '/manifest.json',
 '/data.json',
 '/sftp/',
 '/credits.json',
 "/l'atelier%20d'%C3%A9t%C3%A9",
 '/recherche/table%20(ronde)%20&%20chaises',
 '/tag/c%2B%2B',
 '/docs/Devis%20(2026)%20-%20Dupont%20&%20Fils.pdf',
 '/img/photo%20(1).jpg',
 '/img/T-shirt%20(Select).jpg',
 '/catalogue/Rock%20and%205%20autres%20titres',
 '/blog/1%20or%202%20enfants',
 '/blog/1%20and%201%20%3D%202',
 "/blog/what's%20new;%20and%20more",
 '/a;jsessionid%3DABC123',
 '/a;v%3D1.2',
 "/produit/l'eau%20d'Issey%20-%20100ml",
 '/produit/Set%20de%20table%20(x6)',
 '/prix/10$',
 '/note/*important*',
 "/livre/L'Union%20fait%20la%20force",
 '/livre/Union%20select%20music',
 '/album/Sleep%20(Deluxe)',
 '/album/The%20Sleep;%20Id',
 '/album/Cat%20&%20Dog',
 "/album/Who's%20That%20Girl",
 '/article/%7Bid%7D',
 '/article/%7Bslug%7D/',
 '/p/order%20by%202%20pm',
 '/p/drop%20table%20lamp',
 '/p/Script%20(police)',
 "/p/it's;%20ls-100",
 '/p/Ping-pong%20&%20cat%20toys',
 "/cote/l'info%2024;7",
 "/fr/l'%C3%A9clairage%20%E2%80%93%20(LED)",
 '/menu/entr%C3%A9e;%20plat;%20dessert',
 '/wiki/PHP_(langage)',
 '/wiki/Assert(jeu)']

SCANNERS = ('ghauri/1.3', 'WhatWAF/2.0', 'php2shell/1.0', 'B8RAT/1.0', 'WPProbe/0.9', 'SSTImap/1.2', 'tplmap/0.5', 'OWASP Nettacker',
            'jSQL Injection', 'Mozilla/6.0 (X)', 'BFAC 1.0', 'UserAgent', 'user-agent')
CLIENTS = ('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'WordPress/7.1.4; https://t.test', 'PayPal IPN',
           'Stripe/1.0 (+https://stripe.com/docs/webhooks)', 'UptimeRobot/2.0', 'okhttp/4.12.0', 'Detectify', 'MyUserAgent/1.0')


@unittest.skipUnless(shutil.which('apache2') and Path(MODULES + 'mpm_event.so').is_file(), 'Apache Debian absent')
class ApacheReel(unittest.TestCase):
    OPTIONS, PORT = list(sg8g.DEFAULT_OPTIONS), PORT

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='sg8g-079-'))
        cls.tmp.chmod(0o755)
        (cls.tmp / 'www').mkdir()
        original, sg8g.LOG = sg8g.LOG, cls.tmp / 'blocked.log'
        try:
            rules = sg8g.render((ROOT / 'app' / '8g.rules').read_text(), cls.OPTIONS, skipped_rules=list(sg8g.DEFAULT_SKIP_RULES))
        finally:
            sg8g.LOG = original
        load = '\n'.join('LoadModule {0}_module {1}{0}.so'.format(m, MODULES) for m in ('mpm_event', 'authz_core', 'rewrite', 'headers'))
        (cls.tmp / 'c.conf').write_text(f"""ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{cls.PORT}
PidFile {cls.tmp}/pid
ErrorLog {cls.tmp}/error.log
{load}
User www-data
Group www-data
<VirtualHost *:{cls.PORT}>
ServerName t.test
DocumentRoot {cls.tmp}/www
<Directory {cls.tmp}/www>
Require all granted
</Directory>
{rules}
</VirtualHost>
""")
        cls.server = subprocess.Popen(['apache2', '-X', '-f', str(cls.tmp / 'c.conf')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                cls.status('/')
                break
            except OSError:
                time.sleep(.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        cls.server.wait(timeout=10)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def status(cls, path, method='GET', ua=UA, **headers):
        client = http.client.HTTPConnection('127.0.0.1', cls.PORT, timeout=8)
        client.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in {'Host': 't.test', 'User-Agent': ua, **{k.replace('_', '-'): v for k, v in headers.items()}}.items():
            client.putheader(name, value)
        client.endheaders()
        code = client.getresponse().status
        client.close()
        return code

    def test_attaques_refusees(self):
        self.assertEqual([], [path for path in ATTACKS if self.status(path) != 403])

    def test_trafic_legitime_servi(self):
        self.assertEqual([], [path for path in LEGIT if self.status(path) == 403])

    def test_outils_offensifs(self):
        self.assertEqual([], [ua for ua in SCANNERS if self.status('/robots.txt', ua=ua) != 403])
        self.assertEqual([], [ua for ua in CLIENTS if self.status('/robots.txt', ua=ua) == 403])
        self.assertEqual(403, self.status('/', 'POST', Content_Type='multipart/form-data; boundary=----p2shell0a1b'))
        self.assertNotEqual(403, self.status('/', 'POST', Content_Type='multipart/form-data; boundary=----WebKitFormBoundaryAb12'))

    def test_api_par_lots_pour_un_redacteur_connecte(self):
        self.assertEqual(403, self.status('/wp-json/batch/v1', 'POST'))
        self.assertNotEqual(403, self.status('/wp-json/batch/v1', 'POST', Cookie='wordpress_logged_in_ab=redacteur'))


class Regles(unittest.TestCase):
    def test_8g_inchangee(self):
        import hashlib
        self.assertEqual('f06bd5c2b0b1a6a2c2806e9e87efa0b7c7c6df5ec47c553e7f11eb125506e704', hashlib.sha256((ROOT / 'app' / '8g.rules').read_bytes()).hexdigest())

    def test_catalogue(self):
        own = {r['id'] for r in sg8g.rules_catalogue((ROOT / 'app' / '8g.rules').read_text()) if r['family'] != '8G'}
        self.assertLessEqual({'SG-PATH', 'SG-WP-BATCH', 'SG-WP-UPGRADE', 'SG-PS-DEBUG', 'SG-PS-MODULE'}, own)


if __name__ == '__main__':
    unittest.main()
