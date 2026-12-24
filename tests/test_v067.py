# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.30 : onglet « Bannissements » (pare-feu HestiaCP, ipset, Fail2ban, SmallGuard)."""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

PHP = shutil.which('php')
NOW = int(datetime(2026, 12, 11, 22, 0, 0).timestamp())


def stamp(seconds_ago):
    return datetime.fromtimestamp(NOW - seconds_ago).strftime('%Y-%m-%d %H:%M:%S')


IPSET_T = """Name: blacklist
Type: hash:net
Revision: 7
Header: family inet hashsize 4096 maxelem 18000 bucketsize 12 initval 0x1
Size in memory: 520000
References: 1
Number of entries: 17240
Name: blacklist-tmp
Type: hash:net
Header: family inet hashsize 64 maxelem 18000
Number of entries: 0
Name: country-v6
Type: hash:net
Header: family inet6 hashsize 1024 maxelem 3000
Number of entries: 2048
"""

IPTABLES = """Chain INPUT (policy DROP 120 packets, 6200 bytes)
    pkts      bytes target     prot opt in     out     source               destination
    4821   289260 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set blacklist src
  998877 99887766 fail2ban-WEB  tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            multiport dports 80,443
      12      720 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:22
     300    18000 DROP       tcp  --  *      *       185.1.2.3            0.0.0.0/0            tcp dpt:22

Chain fail2ban-WEB (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      40     2400 REJECT     all  --  *      *       203.0.113.7          0.0.0.0/0            reject-with icmp-port-unreachable
       2      120 REJECT     all  --  *      *       198.51.100.9         0.0.0.0/0            reject-with icmp-port-unreachable
  998000 99800000 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0

Chain fail2ban-SG8G (1 references)
    pkts      bytes target     prot opt in     out     source               destination
       5      300 REJECT     all  --  *      *       192.0.2.44           0.0.0.0/0
"""

IP6TABLES = """Chain INPUT (policy DROP 7 packets, 560 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 ACCEPT     all      lo     *       ::/0                 ::/0
"""


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='sg8g-v067-'))
        fw = self.tmp / 'firewall'
        fw.mkdir()
        (fw / 'banlist.conf').write_text(
            "IP='203.0.113.7' CHAIN='WEB' TIME='21:30:00' DATE='2026-12-11'\n"
            "IP='198.51.100.9' CHAIN='WEB' TIME='20:00:00' DATE='2026-12-11'\n"
            "IP='192.0.2.44' CHAIN='SG8G' TIME='21:50:00' DATE='2026-12-11'\n")
        (fw / 'ipset.conf').write_text(
            "LISTNAME='blacklist' IP_VERSION='v4' SOURCE='script:/usr/local/hestia/install/common/firewall/ipset/blacklist.sh'"
            " AUTOUPDATE='yes' SUSPENDED='no' TIME='03:00:01' DATE='2026-12-11'\n"
            "LISTNAME='country-v6' IP_VERSION='v6' SOURCE='https://raw.githubusercontent.com/ipverse/rir-ip/master/country/cn/ipv6-aggregated.txt'"
            " AUTOUPDATE='no' SUSPENDED='no' TIME='10:00:00' DATE='2026-12-01'\n"
            "LISTNAME='oubliee' IP_VERSION='v4' SOURCE='file:/root/x.txt' AUTOUPDATE='no' SUSPENDED='no' TIME='' DATE=''\n"
            "LISTNAME='bad name;rm' IP_VERSION='v4' SOURCE='x'\n")
        (fw / 'rules.conf').write_text(
            "RULE='1' ACTION='DROP' PROTOCOL='TCP' PORT='0' IP='ipset:blacklist' COMMENT='Liste noire' SUSPENDED='no' TIME='' DATE=''\n"
            "RULE='2' ACTION='ACCEPT' PROTOCOL='TCP' PORT='22' IP='0.0.0.0/0' COMMENT='SSH' SUSPENDED='no' TIME='' DATE=''\n")
        (fw / 'rules6.conf').write_text(
            "RULE='1' ACTION='DROP' PROTOCOL='TCP' PORT='80,443' IP='ipset:country-v6' COMMENT='' SUSPENDED='yes' TIME='' DATE=''\n")
        conf = self.tmp / 'hestia.conf'
        conf.write_text("WEB_SYSTEM='apache2'\nFIREWALL_SYSTEM='iptables'\n")
        db = self.tmp / 'fail2ban.sqlite3'
        con = sqlite3.connect(db)
        con.executescript("""
            CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL,
                              bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON,
                              PRIMARY KEY(ip, jail));
            CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL,
                              bancount INTEGER NOT NULL DEFAULT 1, data JSON);
            INSERT INTO jails VALUES ('apache-abuse', 1), ('sshd', 1), ('smallguard8g', 1), ('recidive', 1), ('vieille', 0);
        """)
        rows = [('203.0.113.7', 'apache-abuse', NOW - 1800, 3600, 3),
                ('192.0.2.44', 'smallguard8g', NOW - 600, 900, 1),
                ('2001:db8::5', 'sshd', NOW - 7200, -1, 1),
                ('198.18.0.1', 'sshd', NOW - 90000, 3600, 1)]
        con.executemany('INSERT INTO bips VALUES (?,?,?,?,?,NULL)', rows)
        con.commit()
        con.close()
        lines = []
        for ago, jail, action, ip in ((50000, 'sshd', 'Ban', '198.18.0.9'), (7200, 'sshd', 'Ban', '2001:db8::5'),
                                      (5400, 'apache-abuse', 'Ban', '198.18.22.10'), (5300, 'apache-abuse', 'Ban', '198.18.22.11'),
                                      (5000, 'apache-abuse', 'Unban', '198.18.22.10'), (1800, 'apache-abuse', 'Ban', '203.0.113.7'),
                                      (1700, 'apache-abuse', 'Ban', '203.0.113.7'), (600, 'smallguard8g', 'Ban', '192.0.2.44')):
            lines.append('{},123 fail2ban.actions        [859]: NOTICE  [{}] {} {}'.format(stamp(ago), jail, action, ip))
        lines.insert(3, '{},001 fail2ban.filter         [859]: INFO    [apache-abuse] Found 198.18.22.11 - {}'.format(stamp(5310), stamp(5310)))
        lines.insert(4, '{},002 fail2ban.actions        [859]: NOTICE  [sshd] Restore Ban 198.18.0.3'.format(stamp(5200)))
        lines.append('{},999 fail2ban.actions        [859]: ERROR   Failed to execute ban jail \'sshd\' action \'hestia\''.format(stamp(300)))
        log = self.tmp / 'fail2ban.log'
        log.write_text('\n'.join(lines) + '\n')
        old = self.tmp / 'fail2ban.log.1'
        old.write_text('{},1 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.18.0.66\n'.format(stamp(700000))
                       + '{},1 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.18.0.77\n'.format(stamp(600000)))
        guard = self.tmp / 'blocked.log'
        guard.write_text('SG8G|{}|a.test|203.0.113.7|SG-SQLI|-|-|GET|/x|403|"union"|"curl"\n'.format(
            datetime.fromtimestamp(NOW - 100).astimezone().strftime('%Y-%m-%dT%H:%M:%S%z')))
        self.saved = {name: getattr(sg8g, name) for name in ('HESTIA_FIREWALL', 'HESTIA_CONF', 'FAIL2BAN_DB', 'FAIL2BAN_LOGS',
                                                              'LOG', 'tool_output', 'RULES', 'system_tool', 'HESTIA_UNBAN', 'root_required')}
        sg8g.root_required = lambda: None  # suite jouable sans root (intégration continue)
        sg8g.HESTIA_FIREWALL, sg8g.HESTIA_CONF, sg8g.FAIL2BAN_DB = fw, conf, db
        sg8g.FAIL2BAN_LOGS = (log, old)
        sg8g.LOG = guard
        sg8g.RULES = ROOT / 'app' / '8g.rules'
        self.calls = []

        def fake_tool(args, timeout=5):
            self.calls.append(list(args))
            if args[:2] == ['ipset', 'list']:
                return IPSET_T
            if args[0] == 'iptables':
                return IPTABLES
            if args[0] == 'ip6tables':
                return IP6TABLES
            return None
        sg8g.tool_output = fake_tool

    def tearDown(self):
        for name, value in self.saved.items():
            setattr(sg8g, name, value)
        shutil.rmtree(self.tmp, ignore_errors=True)


class Synthese(Fixture):
    def test_vue_globale(self):
        data = sg8g.bans_overview(24, now=NOW)
        self.assertTrue(data['firewall'])
        current = {item['ip']: item for item in data['current']}
        self.assertEqual({'203.0.113.7', '198.51.100.9', '192.0.2.44', '2001:db8::5'}, set(current))
        self.assertEqual((['WEB'], ['apache-abuse'], 3), (current['203.0.113.7']['chains'], current['203.0.113.7']['jails'], current['203.0.113.7']['count']))
        self.assertEqual('permanent', current['2001:db8::5']['until'])
        self.assertEqual(NOW - 600 + 900, current['192.0.2.44']['until'])
        self.assertEqual('192.0.2.44', data['current'][0]['ip'])  # plus récent d'abord
        self.assertNotIn('198.18.0.1', current)  # ban expiré
        self.assertEqual(['apache-abuse', 'recidive', 'smallguard8g', 'sshd'], data['jails'])
        self.assertEqual(['recidive'], data['idle_jails'])

    def test_listes_et_compteurs(self):
        data = sg8g.bans_overview(24, now=NOW)
        lists = {item['name']: item for item in data['lists']}
        self.assertEqual({'blacklist', 'country-v6', 'oubliee'}, set(lists))  # nom invalide écarté
        black = lists['blacklist']
        self.assertEqual((17240, 4821, 'blacklist', True), (black['entries'], black['packets'], black['kind'], black['autoupdate']))
        self.assertEqual('DROP', black['rules'][0]['action'])
        self.assertEqual(('country', 2048, True), (lists['country-v6']['kind'], lists['country-v6']['entries'], lists['country-v6']['rules'][0]['suspended']))
        self.assertFalse(lists['oubliee']['loaded'])
        chains = {item['chain']: item for item in data['chains']}
        self.assertEqual({'rules': 2, 'packets': 42, 'bytes': 2520}, {k: chains['WEB'][k] for k in ('rules', 'packets', 'bytes')})
        self.assertEqual(1, chains['SG8G']['rules'])
        texts = ' '.join(h['text'] for h in data['health'])
        self.assertIn('oubliee déclarée mais absente du noyau', texts)
        self.assertIn('country-v6 chargée mais utilisée par aucune règle active', texts)
        self.assertIn('Failed to execute ban', texts)

    def test_historique(self):
        day = sg8g.bans_overview(24, now=NOW)['history']
        self.assertEqual((7, 1), (day['bans'], day['unbans']))  # « Restore Ban » et « Found » ignorés
        self.assertEqual(24, len(day['buckets']))
        self.assertEqual(7, sum(day['buckets']))
        self.assertEqual({'ip': '203.0.113.7', 'bans': 2}, {k: day['top_ips'][0][k] for k in ('ip', 'bans')})
        self.assertEqual([{'network': '198.18.22.0/24', 'bans': 2, 'ips': 2}], day['top_networks'])
        self.assertEqual('apache-abuse', day['top_jails'][0]['jail'])
        self.assertEqual(('Ban', '192.0.2.44'), (day['recent'][0]['action'], day['recent'][0]['ip']))
        week = sg8g.bans_overview(168, now=NOW)['history']
        self.assertEqual((8, 7), (week['bans'], len(week['buckets'])))  # 198.18.0.77 lu dans la rotation .1

    def test_smallguard_et_periode(self):
        data = sg8g.bans_overview(24, now=NOW)
        self.assertEqual(1, data['smallguard']['total'])
        with self.assertRaises(ValueError):
            sg8g.bans_overview(48, now=NOW)

    def test_sans_outils(self):
        sg8g.tool_output = lambda args, timeout=5: None
        sg8g.FAIL2BAN_DB = self.tmp / 'absent.sqlite3'
        data = sg8g.bans_overview(24, now=NOW)
        self.assertFalse(data['ipset_available'])
        self.assertEqual(3, data['current_total'])  # banlist HestiaCP seule
        self.assertIn('Base Fail2ban illisible', ' '.join(h['text'] for h in data['health']))
        self.assertIsNone(data['lists'][0]['entries'])

    def test_commandes_en_lecture(self):
        sg8g.bans_overview(24, now=NOW)
        self.assertIn(['ipset', 'list', '-t'], self.calls)
        self.assertIn(['iptables', '-w', '5', '-L', '-v', '-n', '-x'], self.calls)
        self.assertTrue(all(call[0] in ('ipset', 'iptables', 'ip6tables') or call == ['fail2ban-client', '-d'] for call in self.calls))

    def test_blocages_reseau_par_origine(self):
        net = sg8g.bans_overview(24, now=NOW)['network']
        self.assertTrue(net['available'])
        self.assertEqual({'policy': 127, 'rules': 300, 'ipset': 4821, 'fail2ban': 47, 'total': 5295},
                         {k: net[k]['packets'] for k in ('policy', 'rules', 'ipset', 'fail2ban', 'total')})
        self.assertEqual(6200 + 560, net['policy']['bytes'])
        top = net['top']
        self.assertEqual(['ipset', 'rules', 'policy', 'policy'], [r['kind'] for r in top])  # Fail2ban à part
        self.assertEqual(('185.1.2.3', 'tcp dpt:22', 'INPUT'), (top[1]['source'], top[1]['detail'], top[1]['chain']))
        self.assertEqual(('v6', 7), (top[3]['family'], top[3]['packets']))

    def test_reseau_illisible(self):
        sg8g.tool_output = lambda args, timeout=5: IPSET_T if args[0] == 'ipset' else None
        data = sg8g.bans_overview(24, now=NOW)
        self.assertFalse(data['network']['available'])
        self.assertIn('iptables illisible', ' '.join(h['text'] for h in data['health']))


class FicheEtDebannissement(Fixture):
    def fake(self, name, body):
        path = self.tmp / name
        path.write_text('#!/bin/sh\necho "$0 $*" >> ' + str(self.tmp / 'calls.txt') + '\n' + body + '\n')
        path.chmod(0o755)
        return str(path)

    def test_fiche(self):
        ipset = self.fake('ipset', '[ "$2" = blacklist ] && [ "$3" = 203.0.113.7 ] && exit 0; exit 1')
        sg8g.system_tool = lambda name: ipset if name == 'ipset' else None
        info = sg8g.ip_lookup('203.0.113.7', now=NOW)
        self.assertEqual((['WEB'], ['blacklist']), (info['chains'], info['lists']))
        self.assertEqual('apache-abuse', info['jails'][0]['jail'])
        self.assertEqual((2, '203.0.113.0/24'), (info['bans_7d'], info['network']))
        self.assertEqual(1, len(info['smallguard']))
        calls = (self.tmp / 'calls.txt').read_text()
        self.assertNotIn('country-v6', calls)  # famille IPv6 non testée pour une IPv4
        self.assertNotIn('blacklist-tmp', calls)

    def test_ip_invalide(self):
        for bad in ('1.2.3', '203.0.113.7;id', '$(id)', '', 'a' * 60):
            with self.assertRaises(ValueError, msg=bad):
                sg8g.ip_lookup(bad, now=NOW)
            with self.assertRaises(ValueError, msg=bad):
                sg8g.unban_ip(bad)

    def test_debannir_partout(self):
        banlist = sg8g.HESTIA_FIREWALL / 'banlist.conf'
        client = self.fake('fail2ban-client', 'echo 1')
        unban = self.fake('v-delete-firewall-ban',
                          "grep -v \"IP='$1'\" " + str(banlist) + ' > ' + str(self.tmp / 'b') + ' ; cat ' + str(self.tmp / 'b') + ' > ' + str(banlist))
        sg8g.HESTIA_UNBAN = Path(unban)
        tools = {'fail2ban-client': client, 'flock': shutil.which('flock')}
        sg8g.system_tool = lambda name: tools.get(name)
        lock = self.tmp / 'lock'
        saved_lock = sg8g.HESTIA_FIREWALL_LOCK
        sg8g.HESTIA_FIREWALL_LOCK = str(lock)
        try:
            done = sg8g.unban_ip('203.0.113.7')
        finally:
            sg8g.HESTIA_FIREWALL_LOCK = saved_lock
        self.assertEqual({'ip': '203.0.113.7', 'fail2ban': True, 'hestia': True, 'still_banned': []}, done)
        calls = (self.tmp / 'calls.txt').read_text().splitlines()
        self.assertTrue(calls[0].endswith('fail2ban-client unban 203.0.113.7'))
        self.assertTrue(calls[1].endswith('v-delete-firewall-ban 203.0.113.7 ALL'))
        self.assertNotIn('203.0.113.7', banlist.read_text())
        self.assertIn('198.51.100.9', banlist.read_text())

    def test_debannir_sans_reste_hestia(self):
        client = self.fake('fail2ban-client', 'echo 0')
        sg8g.system_tool = lambda name: {'fail2ban-client': client}.get(name)
        done = sg8g.unban_ip('2001:db8::5')
        self.assertEqual((True, False, []), (done['fail2ban'], done['hestia'], done['still_banned']))


class Panneau(unittest.TestCase):
    def test_onglet_branche(self):
        index = (ROOT / 'panel' / 'index.php').read_text()
        view = (ROOT / 'panel' / 'view.php').read_text()
        self.assertIn("'bans', 'advanced'", index)
        self.assertIn("'bans' => [$bansUrl, 'fa-user-lock', 'Bannissements']", view)
        self.assertIn("require __DIR__ . '/bans.php'", view)
        self.assertIn("['save', 'purge', 'unban']", index)
        self.assertIn("filter_var($unbanIp, FILTER_VALIDATE_IP)", index)
        self.assertIn("($_POST['confirm'] ?? '') !== 'oui'", index)
        self.assertIn('publish "$SOURCE/panel/bans.php" "$WEB/bans.php" 0644', (ROOT / 'install.sh').read_text())
        self.assertIn('bans.php', (ROOT / 'uninstall.sh').read_text())

    @unittest.skipUnless(PHP, 'PHP absent')
    def test_rendu(self):
        data = {'hours': 24, 'now': NOW, 'firewall': True, 'current_total': 1,
                'network': {'available': True, 'policy': {'packets': 127, 'bytes': 6760}, 'rules': {'packets': 300, 'bytes': 18000},
                            'ipset': {'packets': 4821, 'bytes': 289260}, 'fail2ban': {'packets': 47, 'bytes': 2820},
                            'total': {'packets': 5295, 'bytes': 316840},
                            'top': [{'family': 'v4', 'chain': 'INPUT', 'target': 'DROP', 'source': '185.1.2.3', 'detail': 'tcp dpt:22',
                                     'kind': 'rules', 'packets': 300, 'bytes': 18000}]},
                'current': [{'ip': '203.0.113.7', 'chains': ['WEB'], 'jails': ['apache-abuse'], 'since': NOW - 60, 'until': NOW + 3540, 'count': 3},
                            {'ip': '<script>', 'chains': [], 'jails': [], 'since': None, 'until': None, 'count': 1}],
                'lists': [{'name': 'blacklist', 'version': 'v4', 'kind': 'blacklist', 'entries': 17240, 'rules': [{'action': 'DROP', 'protocol': 'TCP', 'port': '0', 'suspended': False}],
                           'packets': 4821, 'date': '2026-12-11', 'autoupdate': True}],
                'chains': [{'chain': 'WEB', 'rules': 2, 'packets': 42}], 'jails': ['apache-abuse'], 'idle_jails': ['recidive'],
                'history': {'bans': 5, 'unbans': 1, 'unique_ips': 4, 'buckets': [0] * 23 + [5],
                            'recent': [{'time': NOW - 60, 'action': 'Ban', 'jail': 'apache-abuse', 'ip': '203.0.113.7'}],
                            'top_ips': [{'ip': '203.0.113.7', 'bans': 2, 'jails': ['apache-abuse']}],
                            'top_jails': [{'jail': 'apache-abuse', 'bans': 4}],
                            'top_networks': [{'network': '198.18.22.0/24', 'bans': 2, 'ips': 2}]},
                'smallguard': {'total': 12, 'unique_ips': 3, 'capped': False},
                'health': [{'level': 'warn', 'text': 'Liste <b>x</b> absente.'}]}
        lookup = {'ip': '203.0.113.7', 'chains': ['WEB'], 'jails': [{'jail': 'apache-abuse', 'until': None}], 'lists': ['blacklist'],
                  'bans_7d': 2, 'smallguard': [{}], 'network': '203.0.113.0/24'}
        php = r'''<?php
            function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
            function sg8gAbuseUrl($ip){ return 'https://www.abuseipdb.com/check/' . rawurlencode((string)$ip); }
            $_SESSION = ['token' => 'jeton'];
            $base = '/plugins/smallguard8g/'; $siteParams = ['user' => 'admin', 'domain' => 'a.test'];
            $activityAllUrl = '/act'; $sgBansPeriod = 24; $sgBanIp = '203.0.113.7';
            $sgBans = json_decode(''' + repr(json.dumps(data)) + r''', true);
            $sgBanLookup = json_decode(''' + repr(json.dumps(lookup)) + r''', true);
            require ''' + repr(str(ROOT / 'panel' / 'bans.php')) + ';'
        out = subprocess.run([PHP], input=php, capture_output=True, text=True, timeout=20)
        self.assertEqual(0, out.returncode, out.stderr)
        html = out.stdout
        self.assertNotIn('Warning', html)
        self.assertNotIn('<script>', html)   # IP invalide écartée, texte échappé
        self.assertNotIn('<b>x</b>', html)
        for needle in ('17 240', 'Bans Fail2ban par heure', 'Fiche <code>203.0.113.7</code>',
                       'name="action" value="unban"', 'name="token" value="jeton"', 'value="oui" required',
                       'apache-abuse · permanent', '198.18.22.0/24', 'DROP TCP tous ports', 'data-sgw-table-filter="sgw-current-rows"',
                       '×3', '59 min', 'recidive', 'IP bannies maintenant', '5\u202f295', 'Ports fermés', 'Règles pare-feu',
                       'Listes IP', 'requêtes refusées', 'Paquets rejetés par origine', '91,0 %', '185.1.2.3', 'tcp dpt:22',
                       '309 Ko', 'flex-grow:4821'):
            self.assertIn(needle, html)


if __name__ == '__main__':
    unittest.main()
