# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.35 : détections Fail2ban (Found), seuils, exemptions et « Proches du ban »."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import sg8g
from test_v067 import NOW, Fixture, stamp

DUMP = """['set', 'loglevel', 'INFO']
['add', 'apache-404', 'auto']
['set', 'apache-404', 'maxretry', 5]
['set', 'apache-404', 'findtime', '10m']
['set', 'apache-404', 'addignoreip', '127.0.0.1/8', '::1', '192.0.2.0/24', 'monitoring.example']
['set', 'apache-abuse', 'maxretry', 3]
['set', 'apache-abuse', 'findtime', '1h']
['set', 'apache-abuse', 'addignoreip', '127.0.0.1/8', '::1', '192.0.2.0/24']
['set', 'sshd', 'maxretry', 5]
['set', 'sshd', 'findtime', 600]
['set', 'sshd', 'addignoreip', '127.0.0.1/8', '::1']
['set', 'recidive', 'maxretry', 5]
['set', 'recidive', 'findtime', '1d']
__import__('os').system('false')
"""


def found(ago, jail, ip, detected=None):
    return '{},100 fail2ban.filter         [859]: INFO    [{}] Found {} - {}'.format(
        stamp(ago), jail, ip, stamp(ago if detected is None else detected))


class Detections(Fixture):
    def setUp(self):
        super().setUp()
        log = sg8g.FAIL2BAN_LOGS[0]
        lines = log.read_text().splitlines()
        lines += [
            # 198.18.8.6 : 4 détections apache-404 en 10 min (seuil 5), une ancienne hors fenêtre.
            found(4000, 'apache-404', '198.18.8.6'),
            found(300, 'apache-404', '198.18.8.6'), found(299, 'apache-404', '198.18.8.6'),
            found(297, 'apache-404', '198.18.8.6'), found(296, 'apache-404', '198.18.8.6'),
            # 198.18.23.155 : 2/5, trop loin du seuil pour « Proches du ban ».
            found(200, 'apache-404', '198.18.23.155'), found(199, 'apache-404', '198.18.23.155'),
            # 203.0.113.7 : banni à 1700 s ; les détections d'avant le ban ne comptent plus.
            found(1750, 'apache-abuse', '203.0.113.7'), found(1720, 'apache-abuse', '203.0.113.7'),
            # 192.0.2.10 : exemptée (ignoreip), Fail2ban l'écrit.
            found(100, 'apache-abuse', '192.0.2.10'),
            '{},101 fail2ban.filter         [859]: INFO    [apache-abuse] Ignore 192.0.2.10 by ip'.format(stamp(100)),
            found(90, 'apache-abuse', '192.0.2.10'), found(80, 'apache-abuse', '192.0.2.10'),
            # 45.9.0.1 : 2/3 sur apache-abuse (fenêtre 1 h), dont une détection datée plus tôt que la ligne.
            found(3000, 'apache-abuse', '45.9.0.1', detected=3100), found(50, 'apache-abuse', '45.9.0.1'),
            # Lignes à ne pas compter.
            '{},102 fail2ban.observer       [859]: INFO    [apache-abuse] Found 45.9.0.1, bad - 2026-12-11 21:00:00, 1 # -> 3'.format(stamp(40)),
            '{},103 fail2ban.actions        [859]: INFO    [apache-abuse] Ignore 45.9.0.1, expired bantime'.format(stamp(30)),
        ]
        lines.sort(key=lambda line: line[:23])
        log.write_text('\n'.join(lines) + '\n')
        self.conf = self.tmp / 'etc-fail2ban'
        (self.conf / 'jail.d').mkdir(parents=True)
        (self.conf / 'jail.local').write_text('[DEFAULT]\nmaxretry = 5\n')
        self.saved.update({name: getattr(sg8g, name) for name in ('FAIL2BAN_CONF', 'FAIL2BAN_SETTINGS_CACHE')})
        sg8g.FAIL2BAN_CONF = self.conf
        sg8g.FAIL2BAN_SETTINGS_CACHE = self.tmp / 'run' / 'fail2ban-settings.json'
        base = sg8g.tool_output

        def tool(args, timeout=5):
            if list(args) == ['fail2ban-client', '-d']:
                self.calls.append(list(args))
                return DUMP
            return base(args, timeout)
        sg8g.tool_output = tool

    def dumps(self):
        return sum(1 for call in self.calls if call == ['fail2ban-client', '-d'])

    def test_durees(self):
        cases = {600: 600, '600': 600, '10m': 600, '1h': 3600, '1h 30m': 5400, '1d12h': 129600, '2 weeks': 1209600,
                 '1mo': 2629800, '1 minute': 60, '': None, '1x': None, '1h;rm': None, True: None, None: None}
        for value, expected in cases.items():
            self.assertEqual(expected, sg8g.f2b_seconds(value), value)

    def test_exemption(self):
        self.assertTrue(sg8g.ip_exempt('192.0.2.10', ['127.0.0.1/8', '192.0.2.0/24']))
        self.assertTrue(sg8g.ip_exempt('::1', ['::1']))
        self.assertFalse(sg8g.ip_exempt('198.18.8.6', ['127.0.0.1/8', 'monitoring.example', '']))
        self.assertFalse(sg8g.ip_exempt('pas-une-ip', ['0.0.0.0/0']))

    def test_seuils_et_cache(self):
        jails = sg8g.fail2ban_settings(NOW)
        self.assertEqual({'apache-404', 'apache-abuse', 'sshd', 'recidive'}, set(jails))
        self.assertEqual((5, 600), (jails['apache-404']['maxretry'], jails['apache-404']['findtime']))
        self.assertEqual((3, 3600, 86400), (jails['apache-abuse']['maxretry'], jails['apache-abuse']['findtime'], jails['recidive']['findtime']))
        self.assertIn('monitoring.example', jails['apache-404']['ignoreip'])
        cache = sg8g.FAIL2BAN_SETTINGS_CACHE
        self.assertEqual(0o600, cache.stat().st_mode & 0o777)
        sg8g.fail2ban_settings(NOW + 60)
        self.assertEqual(1, self.dumps())  # servi par le cache
        (self.conf / 'jail.d' / 'nouvelle.local').write_text('[x]\n')
        sg8g.fail2ban_settings(NOW + 120)
        self.assertEqual(2, self.dumps())  # configuration modifiée
        sg8g.fail2ban_settings(NOW + 4000)
        self.assertEqual(3, self.dumps())  # cache expiré (1 h)
        os.chmod(cache, 0o666)
        sg8g.fail2ban_settings(NOW + 4060)
        self.assertEqual(4, self.dumps())  # cache modifiable par d'autres : ignoré

    def test_sans_fail2ban_client(self):
        sg8g.tool_output = lambda args, timeout=5: None
        self.assertIsNone(sg8g.fail2ban_settings(NOW))
        history = sg8g.fail2ban_history(24, NOW)
        self.assertEqual(([], False), (history['near'], history['thresholds']))

    def test_proches_du_ban(self):
        data = sg8g.bans_overview(24, now=NOW)
        near = {(d['jail'], d['ip']): d for d in data['history']['near']}
        self.assertEqual({('apache-404', '198.18.8.6'), ('apache-abuse', '45.9.0.1')}, set(near))
        first = data['history']['near'][0]
        self.assertEqual(('198.18.8.6', 4, 5, 1, 600), (first['ip'], first['count'], first['maxretry'], first['left'], first['findtime']))
        self.assertEqual((NOW - 300, NOW - 296), (first['first'], first['last']))
        self.assertEqual(2, near[('apache-abuse', '45.9.0.1')]['count'])  # « Found …, bad » non compté
        self.assertTrue(data['history']['thresholds'])
        self.assertFalse(any('Seuils' in item['text'] for item in data['health']))

    def test_historique_inchange(self):
        day = sg8g.bans_overview(24, now=NOW)['history']
        self.assertEqual((7, 1), (day['bans'], day['unbans']))

    def test_fiche_sous_surveillance(self):
        info = sg8g.ip_lookup('198.18.8.6', now=NOW)
        self.assertEqual(1, len(info['detections']))
        det = info['detections'][0]
        self.assertEqual(('apache-404', 4, 5, 1), (det['jail'], det['count'], det['maxretry'], det['left']))
        self.assertEqual(5, info['found_7d'])  # ancienne détection comptée sur 7 jours
        self.assertEqual({'apache-404': 5}, info['found_by_jail'])
        self.assertEqual(([], False, True), (info['exempt'], info['exempt_all'], info['thresholds']))

    def test_fiche_exemptee(self):
        info = sg8g.ip_lookup('192.0.2.10', now=NOW)
        self.assertEqual(['apache-404', 'apache-abuse'], info['exempt'])
        self.assertFalse(info['exempt_all'])  # sshd et recidive ne l'exemptent pas
        self.assertEqual('ip', info['detections'][0]['ignored'])
        sg8g.FAIL2BAN_SETTINGS_CACHE.unlink()
        global DUMP
        saved = DUMP
        try:
            DUMP = '\n'.join(line[:-1] + ", '192.0.2.10']" if 'addignoreip' in line else line for line in saved.splitlines())
            DUMP += "\n['set', 'recidive', 'addignoreip', '192.0.2.10']\n"
            info = sg8g.ip_lookup('192.0.2.10', now=NOW)
        finally:
            DUMP = saved
        self.assertTrue(info['exempt_all'])

    def test_fiche_bannie_sans_detection_en_cours(self):
        info = sg8g.ip_lookup('203.0.113.7', now=NOW)
        self.assertEqual([], info['detections'])
        self.assertEqual(2, info['found_7d'])

    def test_reseau(self):
        info = sg8g.ip_lookup('198.18.8.0/24', now=NOW)
        self.assertEqual(([], 0, [], False), (info['detections'], info['found_7d'], info['exempt'], info['thresholds']))


RENDER = r'''<?php
function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function sg8gAbuseUrl($ip){ return 'https://www.abuseipdb.com/check/' . rawurlencode($ip); }
$d = json_decode(file_get_contents($argv[2]), true);
$sgBans = $d['bans']; $sgBanLookup = $d['lookup']; $sgBanIp = $d['ip'];
$sgBansPeriod = 24; $sgStats = ['total' => 0, 'unique_ips' => 0];
$activityAllUrl = '?tab=activity'; $base = '/list/smallguard8g/'; $siteParams = ['user' => 'u', 'domain' => 'd.fr']; $_SESSION = ['token' => 'x'];
require $argv[1];
'''


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Rendu(Detections):
    def render(self, ip):
        payload = {'bans': sg8g.bans_overview(24, now=NOW), 'lookup': sg8g.ip_lookup(ip, now=NOW), 'ip': ip}
        (self.tmp / 'render.php').write_text(RENDER)
        (self.tmp / 'data.json').write_text(json.dumps(payload))
        run = subprocess.run(['php', str(self.tmp / 'render.php'), str(ROOT / 'panel' / 'bans.php'), str(self.tmp / 'data.json')],
                             capture_output=True, text=True, timeout=30)
        self.assertNotIn('Warning', run.stdout + run.stderr)
        self.assertNotIn('Fatal', run.stdout + run.stderr)
        return run.stdout

    def test_fiche_et_tableau(self):
        html = self.render('198.18.8.6')
        self.assertIn('Sous surveillance', html)
        self.assertIn('apache-404 · 4/5 en 10 min', html)
        self.assertIn('5 sur 7 jours', html)
        self.assertIn('id="sgw-near-title"', html)
        self.assertIn('<td><code>apache-abuse</code></td>', html)
        self.assertIn('data-sort="0.8"', html)

    def test_fiche_exemptee(self):
        html = self.render('192.0.2.10')
        self.assertIn('Exemption</dt>', html)
        self.assertIn('apache-404, apache-abuse', html)
        self.assertNotIn('Sous surveillance', html.split('sgw-near-title')[0].split('sgw-ipcard')[0])


if __name__ == '__main__':
    unittest.main()
