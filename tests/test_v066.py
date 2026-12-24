# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.27 : texte détecté et User-Agent dans le journal, filtre Fail2ban compatible."""
import json
import re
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
PHP = shutil.which('php')
MODULES = Path('/usr/lib/apache2/modules')
PORT = 18201
IP4 = r'(?P<host>(?:\d{1,3}\.){3}\d{1,3})'
OLD = 'SG8G|2026-12-10T17:37:56+0100|exemple.fr|203.0.113.15|8G-UA-011|-|-|HEAD|/|403'
NEW = OLD + '|"Scan"|"Mozilla/5.0 (compatible; NetScanner \\"x\\"|y)"'


def autoban_regex():
    text = (ROOT / 'panel' / 'autoban.php').read_text()
    line = re.search(r'^failregex = (.*)$', text, re.M).group(1)
    return re.compile(line.replace('<IP4>', IP4))


class Generateur(unittest.TestCase):
    def test_chaque_blocage_note_le_texte(self):
        conf = sg8g.render(RAW, sorted(sg8g.ALL_OPTIONS), hosts=('a.test',), db_aliases=('gestionbdd',))
        blocks = re.findall(r'^RewriteRule .*\[F,L,E=SG_RULE:[^\]]*\]$', conf, re.M)
        self.assertGreater(len(blocks), 150)
        for line in blocks:
            self.assertRegex(line, r',E=SG_MATCH:%0\]$')
        self.assertEqual(conf.count('E=SG_RULE:'), conf.count('E=SG_MATCH:%0'))

    def test_format_du_journal(self):
        conf = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS))
        self.assertIn(r'|%>s|\"%<{SG_MATCH}e\"|\"%{User-Agent}i\"" sg8g', conf)
        self.assertNotIn('%q', conf)
        self.assertNotIn('Cookie', conf.split('<IfFile')[1].split('</IfFile>')[0])

    def test_catalogue_inchange(self):
        # Le catalogue affiché dans « Règles » reste lisible, sans la mécanique de journalisation.
        self.assertFalse(any('SG_MATCH' in r.get('directive', '') for r in sg8g.rules_catalogue(RAW)))

    def test_reapplication_demandee(self):
        self.assertEqual((ROOT / 'VERSION').read_text().strip(), (ROOT / 'app' / 'VERSION').read_text().strip())


class Lecture(unittest.TestCase):
    def test_ancien_format(self):
        row = sg8g.decode_log_line(OLD)
        self.assertEqual(['8G-UA-011', 'HEAD', '/', '403', None, None], row[4:])
        self.assertEqual('/a|b', sg8g.decode_log_line(OLD.replace('|/|', '|/a|b|'))[6])

    def test_nouveau_format(self):
        row = sg8g.decode_log_line(NEW)
        self.assertEqual('203.0.113.15', row[3])
        self.assertEqual('Scan', row[8])
        self.assertEqual('Mozilla/5.0 (compatible; NetScanner "x"|y)', row[9])

    def test_echappements_apache(self):
        row = sg8g.decode_log_line(OLD + r'|"a\\b\x01\"c"|"ua\tz"')
        self.assertEqual(('a\\b\x01"c', 'ua\tz'), (row[8], row[9]))

    def test_regle_negative_et_sans_user_agent(self):
        row = sg8g.decode_log_line(OLD + '|""|"-"')
        self.assertEqual(('', None), (row[8], row[9]))

    def test_chemin_avec_barre_et_guillemet(self):
        line = OLD.replace('|/|', '|/x|"y"|403|z|') + '|"q"|"Mozilla"'
        row = sg8g.decode_log_line(line)
        self.assertEqual(('/x|"y"|403|z', 'q', 'Mozilla'), (row[6], row[8], row[9]))

    def test_evenements(self):
        tmp = Path(tempfile.mkdtemp(prefix='sg8g-v066-'))
        original, rules = sg8g.LOG, sg8g.RULES
        try:
            sg8g.LOG = tmp / 'blocked.log'
            sg8g.RULES = ROOT / 'app' / '8g.rules'
            sg8g.LOG.write_text(OLD + '\n' + NEW + '\n')
            items = sg8g.log_events(limit=10)
            self.assertEqual(('Scan', 'Mozilla/5.0 (compatible; NetScanner "x"|y)'), (items[0]['detecte'], items[0]['agent']))
            self.assertEqual((None, None), (items[1]['detecte'], items[1]['agent']))
            sg8g.LOG.write_text(OLD + '|"' + 'a' * 900 + '"|"' + 'b' * 900 + '"\n')
            item = sg8g.log_events(limit=1)[0]
            self.assertEqual((512, 512), (len(item['detecte']), len(item['agent'])))
        finally:
            sg8g.LOG, sg8g.RULES = original, rules
            shutil.rmtree(tmp)


class Fail2ban(unittest.TestCase):
    def test_filtre_lit_les_deux_formats(self):
        regex = autoban_regex()
        for rule in ('SG-SCANNER', 'SG-SQLI', 'SG-LEAK'):
            for line in (OLD, NEW):
                found = regex.fullmatch(line.replace('8G-UA-011', rule).split('|', 2)[0] + '||' + line.replace('8G-UA-011', rule).split('|', 2)[2])
                self.assertIsNotNone(found, (rule, line))
                self.assertEqual('203.0.113.15', found.group('host'))
        self.assertIsNone(regex.fullmatch(OLD.replace('|2026-12-10T17:37:56+0100|', '||')))  # 8G : jamais banni
        # Un User-Agent piégé ne déplace pas l'IP capturée.
        trap = 'SG8G||d.test|198.51.100.7|SG-SQLI|-|-|GET|/|403|"x"|"|1.2.3.4|SG-SQLI|-|-|GET|/|403"'
        self.assertEqual('198.51.100.7', regex.fullmatch(trap).group('host'))

    def test_etat_du_filtre_installe(self):
        tmp = Path(tempfile.mkdtemp(prefix='sg8g-v066-f2b-'))
        try:
            path = tmp / 'smallguard8g.conf'
            self.assertEqual('absent', sg8g.fail2ban_filter_state(path))
            text = (ROOT / 'panel' / 'autoban.php').read_text()
            block = text.split("<<'EOF'\n", 1)[1].split('\nEOF', 1)[0]
            path.write_text(block)
            self.assertEqual('ok', sg8g.fail2ban_filter_state(path))
            path.write_text(block.replace(r'403(?:\|.*)?$', '403$'))
            self.assertEqual('outdated', sg8g.fail2ban_filter_state(path))
            link = tmp / 'lien.conf'
            link.symlink_to(path)
            self.assertEqual('absent', sg8g.fail2ban_filter_state(link))
        finally:
            shutil.rmtree(tmp)


class Panneau(unittest.TestCase):
    def render(self, engine):
        php = r'''<?php
            function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
            $_SESSION=['token'=>'essai'];
            $sgEngine=''' + json.dumps(engine).replace('{', '[').replace('}', ']').replace('":', '"=>') + r''';
            $sgAdmin=true;$sgDefaults=[];
            $sgRecommendedSkipped=[];$sgSelected=['user'=>'admin','domain'=>'example.test','active'=>false];
            $sgOptions=[];$sgGroups=[];$sgCatalogue=[];
            $sgAll=[$sgSelected];$sgLookup=['admin/example.test'=>$sgSelected];
            $sgTab='autoban';$sgError='';$sgSuccess='';$sgDiagnostic=[];$sgVersion='0.4.27';
            $sgFilterDomain='';$sgFilterUrl='';$sgFilterIp='';$sgFilterRule='';$sgFilterSince='';$sgFilterUntil='';$sgEvents=[];
            require ''' + json.dumps(str(ROOT / 'panel/view.php')) + ';'
        result = subprocess.run(['php'], input=php, capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout

    @unittest.skipUnless(PHP, 'PHP absent')
    def test_alerte_filtre_perime(self):
        self.assertIn('Filtre Fail2ban à mettre à jour', self.render({'ready': True, 'fail2ban_filter': 'outdated'}))
        for state in ('ok', 'absent'):
            self.assertNotIn('Filtre Fail2ban à mettre à jour', self.render({'ready': True, 'fail2ban_filter': state}))
        self.assertNotIn('Filtre Fail2ban à mettre à jour', self.render({'ready': True}))

    def test_tiroir(self):
        view = (ROOT / 'panel' / 'view.php').read_text()
        js = (ROOT / 'panel' / 'ui.js').read_text()
        for needle in ('id="sgw-log-match"', 'id="sgw-log-agent"', 'data-match-state=', 'data-agent='):
            self.assertIn(needle, view)
        self.assertIn("document.createElement('mark')", js)
        self.assertNotIn('innerHTML', js)


def free(port):
    with socket.socket() as s:
        return s.connect_ex(('127.0.0.1', port)) != 0


@unittest.skipUnless(APACHE and (MODULES / 'mod_rewrite.so').is_file(), 'Apache absent')
class ApacheReel(unittest.TestCase):
    def test_journal_reel(self):
        if not free(PORT):
            self.skipTest('port occupé')
        tmp = Path(tempfile.mkdtemp(prefix='sg8g-v066-apache-'))
        (tmp / 'logs').mkdir()
        (tmp / 'htdocs').mkdir()
        (tmp / 'htdocs' / 'index.html').write_text('ok')
        original = sg8g.LOG
        sg8g.LOG = tmp / 'logs' / 'blocked.log'
        try:
            rules = sg8g.render(RAW, list(sg8g.DEFAULT_OPTIONS) + ['host_strict', 'empty_ua'],
                                skipped_rules=sg8g.DEFAULT_SKIP_RULES, hosts=('site.test',))
            conf = tmp / 'httpd.conf'
            conf.write_text(f'''ServerRoot "/etc/apache2"
ServerName localhost
Listen 127.0.0.1:{PORT}
PidFile {tmp}/httpd.pid
ErrorLog {tmp}/error.log
LoadModule mpm_event_module {MODULES}/mod_mpm_event.so
LoadModule authz_core_module {MODULES}/mod_authz_core.so
LoadModule rewrite_module {MODULES}/mod_rewrite.so
LoadModule headers_module {MODULES}/mod_headers.so
<VirtualHost 127.0.0.1:{PORT}>
ServerName site.test
DocumentRoot "{tmp}/htdocs"
<Directory "{tmp}/htdocs">
Require all granted
</Directory>
{rules}
</VirtualHost>
''')
            result = subprocess.run([APACHE, '-f', str(conf), '-k', 'start'], capture_output=True, text=True)
            self.assertEqual(0, result.returncode, result.stderr)
            for _ in range(50):
                if not free(PORT):
                    break
                time.sleep(0.1)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def get(path, agent='Mozilla/5.0 Chrome/131', host='site.test'):
                headers = {'Host': host}
                if agent is not None:
                    headers['User-Agent'] = agent
                try:
                    return opener.open(urllib.request.Request('http://127.0.0.1:%d%s' % (PORT, path), headers=headers), timeout=5).status
                except urllib.error.HTTPError as error:
                    # Apache écrit après la réponse et depuis plusieurs processus : attendre la ligne garde l'ordre.
                    blocked.append(path)
                    for _ in range(50):
                        if sg8g.LOG.is_file() and len(sg8g.LOG.read_text().splitlines()) >= len(blocked):
                            break
                        time.sleep(0.05)
                    return error.code
            blocked = []
            try:
                self.assertEqual(200, get('/index.html'))
                self.assertEqual(403, get('/index.html', 'Mozilla/5.0 (compatible; NetScanner "x"|y)'))
                self.assertEqual(403, get('/index.html?id=1%20UNION%20select%201'))
                self.assertEqual(403, get('/index.html', ''))
                self.assertEqual(403, get('/index.html', host='autre.test'))
            finally:
                subprocess.run([APACHE, '-f', str(conf), '-k', 'stop'], capture_output=True)
                for _ in range(50):
                    if free(PORT):
                        break
                    time.sleep(0.1)
            lines = sg8g.LOG.read_text().splitlines()
            self.assertEqual(4, len(lines), lines)
            rows = [sg8g.decode_log_line(line) for line in lines]
            scan, sqli, empty, host = rows
            self.assertEqual('8G-UA-011', scan[4])
            self.assertEqual('scan', scan[8].lower())
            self.assertEqual('Mozilla/5.0 (compatible; NetScanner "x"|y)', scan[9])
            self.assertTrue(sqli[4].startswith(('SG-SQLI', '8G-QS')), sqli[4])
            self.assertIn('select', sqli[8].lower())
            self.assertEqual(('SG-EMPTY-UA', ''), (empty[4], empty[8]))
            self.assertEqual(('SG-HOST', ''), (host[4], host[8]))
            regex = autoban_regex()
            stripped = [re.sub(r'^(SG8G)\|[^|]*\|', r'\1||', line) for line in lines]
            self.assertEqual(sqli[4].startswith('SG-SQLI'), bool(regex.fullmatch(stripped[1])))
        finally:
            sg8g.LOG = original
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
