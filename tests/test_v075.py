# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.41 : fuseau du serveur et effet réel des listes IP dans Bannissements."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg8g
from test_v067 import NOW, Fixture
from test_v070 import RENDER

IP = '203.0.113.237'
HEAD = """Chain INPUT (policy DROP 10 packets, 600 bytes)
    pkts      bytes target     prot opt in     out     source               destination
     100     6000 ACCEPT     all  --  lo     *       0.0.0.0/0            0.0.0.0/0
      50     3000 ACCEPT     all  --  *      *       198.51.100.1         0.0.0.0/0
     900    90000 ACCEPT     all  --  *      *       0.0.0.0/0            0.0.0.0/0            state RELATED,ESTABLISHED
     800    80000 fail2ban-WEB  tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            multiport dports 80,443
"""
DROP = "       5      300 DROP       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set blacklist src\n"
WEB = "    5752   339000 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            multiport dports 80,443\n"
TAIL = """
Chain fail2ban-WEB (1 references)
    pkts      bytes target     prot opt in     out     source               destination
     998    99800 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0
"""


class Listes(Fixture):
    def state(self, rules, member=('blacklist',), ip=IP, head=HEAD):
        sg8g.tool_output = lambda args, timeout=5: None if rules is None else head + rules + TAIL
        return sg8g.list_block_state(ip, list(member))

    def test_drop_avant_accept(self):
        self.assertEqual(('blocked', ['blacklist']), tuple(self.state(DROP + WEB)[k] for k in ('state', 'by')))

    def test_drop_apres_accept(self):
        info = self.state(WEB + DROP)
        self.assertEqual(('unblocked', {'blacklist': 'règle placée après l’ACCEPT web'}), (info['state'], info['reasons']))

    def test_une_liste_suffit(self):
        info = self.state(DROP + WEB, ('blacklist', 'autre'))
        self.assertEqual(('blocked', ['blacklist']), (info['state'], info['by']))

    def test_autres_ports_et_un_seul_port_web(self):
        self.assertIn('autres ports', self.state(DROP.replace(' src\n', ' src tcp dpt:22\n') + WEB)['reasons']['blacklist'])
        self.assertIn('80 et 443', self.state(DROP.replace(' src\n', ' src tcp dpt:443\n') + WEB)['reasons']['blacklist'])
        self.assertEqual('blocked', self.state(DROP.replace(' src\n', ' src tcp dpts:1:1000\n') + WEB)['state'])

    def test_sans_regle_suspendue_non_chargee(self):
        self.assertIn('aucune règle', self.state(WEB, ('orpheline',))['reasons']['orpheline'])
        self.assertIn('non chargée', self.state(WEB)['reasons']['blacklist'])
        rules = sg8g.HESTIA_FIREWALL / 'rules.conf'
        rules.write_text(rules.read_text().replace("COMMENT='Liste noire' SUSPENDED='no'", "COMMENT='Liste noire' SUSPENDED='yes'"))
        self.assertIn('suspendue', self.state(WEB)['reasons']['blacklist'])

    def test_liste_autorisee(self):
        self.assertIn('autorisation', self.state(DROP.replace('DROP  ', 'ACCEPT') + WEB)['reasons']['blacklist'])

    def test_ip_autorisee_avant_la_liste(self):
        self.assertEqual('unblocked', self.state(DROP + WEB, ip='198.51.100.1')['state'])

    def test_ipv6_illisible_et_hors_liste(self):
        head = HEAD.replace('0.0.0.0/0', '::/0     ').replace('198.51.100.1', '2001:db8::1 ').replace(' --  ', '     ')
        rules = (DROP + WEB).replace('0.0.0.0/0', '::/0     ').replace(' --  ', '     ')
        self.assertEqual('blocked', self.state(rules, ip='2001:db8::5', head=head)['state'])
        self.assertEqual('unknown', self.state(None)['state'])
        self.assertEqual('none', self.state(DROP, ())['state'])


class Fuseau(Fixture):
    def test_nom_du_fuseau(self):
        zone = self.tmp / 'usr/share/zoneinfo/Europe/Paris'
        zone.parent.mkdir(parents=True)
        zone.write_bytes(b'TZif')
        link = self.tmp / 'localtime'
        link.symlink_to(zone)
        self.assertEqual('Europe/Paris', sg8g.server_timezone(link, self.tmp / 'absent'))
        named = self.tmp / 'timezone'
        named.write_text('America/Argentina/Buenos_Aires\n')
        self.assertEqual('America/Argentina/Buenos_Aires', sg8g.server_timezone(self.tmp / 'absent', named))
        named.write_text('../../etc/passwd')
        self.assertRegex(sg8g.server_timezone(self.tmp / 'absent', named), r'^[+-]\d\d:\d\d$')


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Rendu(Fixture):
    STAMP = 1797970800  # 22/12/2026 20:20:00 UTC, 21:20:00 à Paris

    def render(self, zone='Europe/Paris', **lookup):
        bans = sg8g.bans_overview(24, now=NOW)
        self.assertIn('timezone', bans)
        bans.update(timezone=zone, now=self.STAMP)
        data = {'ip': IP, 'chains': [], 'jails': [], 'lists': ['blacklist'], 'network': '203.0.113.0/24', 'thresholds': True,
                'detections': [{'jail': 'recidive', 'ip': IP, 'count': 2, 'maxretry': 5, 'findtime': 86400, 'left': 3,
                                'first': self.STAMP, 'last': self.STAMP, 'ignored': None}]}
        data.update(lookup)
        (self.tmp / 'r.php').write_text(RENDER)
        (self.tmp / 'd.json').write_text(json.dumps({'bans': bans, 'lookup': data, 'ip': IP}))
        run = subprocess.run(['php', '-d', 'date.timezone=UTC', str(self.tmp / 'r.php'), str(ROOT / 'panel/bans.php'), str(self.tmp / 'd.json')],
                             capture_output=True, text=True, timeout=30)
        self.assertNotRegex(run.stdout + run.stderr, 'Warning|Fatal|Deprecated')
        return run.stdout

    def test_heure_du_serveur_avec_php_en_utc(self):
        html = self.render()
        self.assertIn('dernière 21:20:00', html)
        self.assertIn('relevé 21:20:00', html)
        self.assertNotIn('20:20:00', html)
        self.assertIn('dernière 21:20:00', self.render('+01:00'))
        self.assertIn('dernière 20:20:00', self.render('Mars/Olympus'))  # fuseau inconnu : celui de PHP

    def test_badges(self):
        html = self.render(list_state={'state': 'blocked', 'by': ['blacklist'], 'reasons': {}})
        self.assertIn('Bloquée par liste IP', html)
        self.assertIn('Accès web coupé par blacklist', html)
        self.assertNotIn('Sous surveillance', html)
        html = self.render(list_state={'state': 'unblocked', 'by': [], 'reasons': {'blacklist': 'règle suspendue'}})
        self.assertIn('Listée, non bloquée', html)
        self.assertIn('blacklist : règle suspendue', html)
        self.assertIn('Sous surveillance', self.render(list_state={'state': 'none', 'by': [], 'reasons': {}}, lists=[]))
        self.assertIn('</span>Bannie<', self.render(chains=['WEB'], list_state={'state': 'blocked', 'by': ['blacklist'], 'reasons': {}}))


if __name__ == '__main__':
    unittest.main()
