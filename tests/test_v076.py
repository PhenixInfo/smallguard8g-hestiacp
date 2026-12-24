# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.42 : vue simplifiée d'Activité et de Bannissements."""
import json
import re
import shutil
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path

import test_v067
import test_v072
from test_v070 import RENDER

ROOT = Path(__file__).resolve().parents[1]
sg8g, NOW = test_v067.sg8g, test_v067.NOW
VOID = {'input', 'br', 'link', 'meta', 'img', 'hr', 'col'}


class Balises(HTMLParser):
    """Vérifie l'imbrication : une balise mal fermée casse la page du panneau."""

    def __init__(self):
        super().__init__()
        self.stack, self.errors = [], []

    def handle_starttag(self, tag, attrs):
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack.pop() != tag:
            self.errors.append((tag, self.getpos()))


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Activite(unittest.TestCase):
    def render(self, *args, **kwargs):
        return test_v072.Rendu().render(*args, **kwargs)

    def test_structure(self):
        for scope in ('all', 'site'):
            check = Balises()
            check.feed(self.render(scope))
            self.assertEqual(([], []), (check.errors, check.stack), scope)

    def test_recherche_ouvre_la_fiche(self):
        html = self.render('all')
        form = re.search(r'<form[^>]*sgw-ipsearch.*?</form>', html, re.S).group(0)
        self.assertIn('#sgw-ip"', form)
        self.assertIn('name="tab" value="bans"', form)
        self.assertIn('name="ip"', form)

    def test_classements_et_filtres_replies(self):
        html = self.render('all')
        self.assertIn('Domaines les plus ciblés', html)
        self.assertGreaterEqual(html.count('sgw-top is-ranked'), 2)
        self.assertRegex(html, r'<details class="sgw-journal-head">')
        html = self.render('site', filter_ip='198.51.100.9')
        self.assertRegex(html, r'<details class="sgw-journal-head" open>')
        self.assertIn('Filtres (1)', html)


@unittest.skipUnless(shutil.which('php'), 'php absent')
class Bannissements(test_v067.Fixture):
    def render(self, **bans):
        data = sg8g.bans_overview(24, now=NOW)
        data.update(bans)
        (self.tmp / 'r.php').write_text(RENDER)
        (self.tmp / 'd.json').write_text(json.dumps({'bans': data, 'lookup': {}, 'ip': ''}))
        run = subprocess.run(['php', str(self.tmp / 'r.php'), str(ROOT / 'panel/bans.php'), str(self.tmp / 'd.json')],
                             capture_output=True, text=True, timeout=30)
        self.assertNotRegex(run.stdout + run.stderr, 'Warning|Fatal|Deprecated')
        check = Balises()
        check.feed(run.stdout)
        self.assertEqual(([], []), (check.errors, check.stack))
        return run.stdout

    def test_etat(self):
        self.assertIn('Tout fonctionne', self.render(health=[]))
        html = self.render(health=[{'level': 'bad', 'text': 'Pare-feu désactivé'}])
        self.assertNotIn('Tout fonctionne', html)
        self.assertIn('1 point à vérifier', html)
        self.assertIn('Pare-feu désactivé', html)

    def test_essentiel_visible_detail_replie(self):
        html = self.render()
        visible = re.sub(r'<details class="sgw-fold".*?</details>', '', html, flags=re.S)
        for text in ('IP bannies maintenant', 'proches du ban', 'Bannies maintenant', 'Listes qui bloquent le plus'):
            self.assertIn(text, visible)
        for text in ('Règles qui rejettent le plus', 'Chaînes du pare-feu', 'Derniers événements Fail2ban', 'IP récidivistes', 'sgw-current-rows', '<tfoot>'):
            self.assertNotIn(text, visible)
            self.assertIn(text, html)  # replié, jamais perdu
        self.assertEqual(4, html.count('class="sgw-fold"'))

    def test_temps_restant_explicite(self):
        rows = [{'ip': '203.0.113.%d' % i, 'chains': ['WEB'], 'jails': ['recidive'], 'since': NOW - 86400 * 2, 'until': until, 'count': 1}
                for i, until in enumerate((NOW + 86400 * 8, 'permanent', None))]
        html = self.render(current=rows, current_total=3)
        for text in ('encore 8 j', 'ban permanent', 'durée inconnue', 'style="width:80%"', 'Fin du ban : ', '<th>Temps restant</th>'):
            self.assertIn(text, html)

    def test_cartes_ouvrent_le_detail(self):
        html = self.render()
        targets = re.findall(r'data-sgw-open-fold="(\w+)"', html)
        self.assertEqual(['bans', 'near', 'history', 'firewall'], targets)
        for target in targets:
            self.assertIn('id="sgw-fold-%s"' % target, html)
        self.assertNotIn('data-sgw-open-fold="bans"', self.render(current=[], current_total=0))

    def test_sans_donnees(self):
        html = self.render(current=[], current_total=0, lists=[], health=[])
        self.assertIn('Aucune IP bannie en ce moment.', html)
        self.assertIn('Aucun paquet bloqué par une liste.', html)


if __name__ == '__main__':
    unittest.main()
