# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.40 : comptes et domaines HestiaCP, bans d'une IP, dépôt publiable."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sg8g
from test_v067 import NOW, Fixture, stamp


class Formats(unittest.TestCase):
    def test_comptes_hestiacp(self):
        for user in ('admin', 'Client', '3wsite', 'jean.dupont', 'a', 'web_1', 'x-y'):
            self.assertTrue(sg8g.USER_RE.fullmatch(user), user)
        for user in ('', '.', '..', '-x', 'x-', '../x', 'a/b', 'a b', 'a;b', 'a\n', '.x', 'é', 'a' * 33):
            self.assertIsNone(sg8g.USER_RE.fullmatch(user), repr(user))

    def test_domaines_internationalises(self):
        for domain in ('exemple.fr', 'xn--e1afmkfd.xn--p1ai', 'a-b.co.uk'):
            self.assertTrue(sg8g.DOMAIN_RE.fullmatch(domain), domain)
        for domain in ('exemple', 'a..fr', '-a.fr', 'a.fr/', 'a.f1', 'a.xn--', 'a.xn--b-', 'a.fr\n'):
            self.assertIsNone(sg8g.DOMAIN_RE.fullmatch(domain), repr(domain))


class BansDUneIp(Fixture):
    def test_ban_hors_palmares_et_hors_recents(self):
        """Une IP bannie une fois, noyée sous plus de 60 événements et hors du top 10, doit rester comptée."""
        lines = ['{},1 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.18.9.9'.format(stamp(90000))]
        for i in range(120):
            lines.append('{},1 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.18.7.{}'.format(stamp(80000 - i), i % 20))
        sg8g.FAIL2BAN_LOGS[0].write_text('\n'.join(lines) + '\n')
        info = sg8g.ip_lookup('198.18.9.9', now=NOW)
        self.assertEqual(1, info['bans_7d'])
        self.assertEqual([('Ban', 'sshd')], [(e['action'], e['jail']) for e in info['events']])


class Depot(unittest.TestCase):
    def test_sommes_sans_fichier_cache(self):
        """Un fichier ignoré par git dans SHA256SUMS ferait échouer l'installation depuis un clone."""
        names = [line.split(None, 1)[1].lstrip('*') for line in (ROOT / 'SHA256SUMS').read_text().splitlines()]
        self.assertEqual([], [n for n in names if n.startswith('.') or '/.' in n or '__pycache__' in n])
        self.assertIn('app/sg8g.py', names)

    def test_install_sans_grep_q_sous_pipefail(self):
        self.assertIsNone(re.search(r'apache2ctl[^\n]*\|\s*grep -q', (ROOT / 'install.sh').read_text()))

    def test_licence_dans_chaque_source(self):
        files = [p for d in ('app', 'panel', 'tests') for p in (ROOT / d).glob('*') if p.suffix in ('.py', '.php', '.js', '.css')]
        self.assertEqual([], [p.name for p in files if 'SPDX-License-Identifier' not in p.read_text(encoding='utf-8')[:600]])


if __name__ == '__main__':
    unittest.main()
