# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.14 : refonte du panneau (thèmes clair et Dark), nettoyage et journal HestiaCP."""
import json
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g  # noqa: E402


def render(tab='protection', dark=False, stats=None, pending=False, events=None):
    php = r'''<?php
    function sg8gEscape($v){ return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
    $_SESSION=['token'=>'jeton'];
    $sgEngine=['ready'=>true,'signature_count'=>121,'version'=>'1.5'];
    $sgAdmin=true; $sgVersion='0.4.14';
    $sgOptions=['data_leak'=>'Fichiers','nosniff'=>'nosniff','cms'=>'WordPress et PrestaShop','indexes'=>'Listing'];
    $sgDefaults=['data_leak','indexes','cms'];
    $sgGroups=['QS'=>'Paramètres URL','URI'=>'Chemins URL'];
    $sgCatalogue=[['id'=>'8G-QS-007','group'=>'QS','name'=>'Balises','pattern'=>'x'],['id'=>'SG-LEAK','group'=>'SG','name'=>'Secrets','pattern'=>'']];
    $sgRecommendedSkipped=['8G-UA-003','8G-RH-001'];
    $sgSelected=['user'=>'admin','domain'=>'exemple.fr','active'=>true,'needs_reapply'=>__PENDING__,'generator_version'=>'0.4.14',
      'options'=>['data_leak','cms'],'skip'=>['URI'],'skip_rules'=>['8G-UA-003'],
      'exceptions'=>[['rule'=>'8G-QS-007','method'=>'GET','path'=>'/wc-api/callback']]];
    $sgAll=[$sgSelected, ['user'=>'u2','domain'=>'autre.fr','active'=>false]];
    $sgLookup=['admin/exemple.fr'=>$sgSelected];
    $sgTab='__TAB__'; $sgError=''; $sgSuccess=''; $sgDiagnostic=[]; $sgDark=__DARK__;
    $sgStats=json_decode(__STATS__, true);
    $sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=''; $sgFilterRule=''; $sgFilterSince=''; $sgFilterUntil='';
    $sgEvents=json_decode(__EVENTS__, true);
    require __VIEW__;
    '''
    php = (php.replace('__TAB__', tab).replace('__DARK__', 'true' if dark else 'false')
           .replace('__PENDING__', 'true' if pending else 'false')
           .replace('__STATS__', repr(json.dumps(stats or {})))
           .replace('__EVENTS__', repr(json.dumps(events or [])))
           .replace('__VIEW__', json.dumps(str(ROOT / 'panel' / 'view.php'))))
    result = subprocess.run(['php'], input=php, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout


class Fields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.names, self.classes = [], []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag in ('input', 'textarea', 'select') and d.get('name'):
            self.names.append(d['name'])
        if tag == 'main':
            self.classes = (d.get('class') or '').split()


@unittest.skipUnless(shutil.which('php'), 'PHP indisponible')
class Panneau(unittest.TestCase):
    def test_champs_post_inchanges(self):
        p = Fields(); p.feed(render())
        for name in ('token', 'action', 'user', 'domain', 'enabled', 'options[]', 'skip[]', 'skip_rules', 'rule_exceptions'):
            self.assertIn(name, p.names)
        self.assertNotIn('profile', p.names)   # V0.4.21 : profils supprimés

    def test_theme_dark(self):
        p = Fields(); p.feed(render(dark=True))
        self.assertIn('sgw-theme-dark', p.classes)
        p = Fields(); p.feed(render(dark=False))
        self.assertNotIn('sgw-theme-dark', p.classes)

    def test_statistiques_affichees_et_tolerees(self):
        html = render(stats={'total': 42, 'unique_ips': 7, 'domains': {'exemple.fr': 40}, 'hourly': [0] * 23 + [42],
                             'top': [{'id': '8G-URI-056', 'name': 'Fichiers <b>', 'count': 30}]})
        self.assertIn('8G-URI-056', html)
        self.assertIn('40<small> / 24 h</small>', html)
        self.assertIn('Fichiers &lt;b&gt;', html)
        self.assertIn('aucun blocage en 24 h', render(stats={}))
        self.assertIn('Aucun blocage sur la période', render(tab='activity', stats={}))

    def test_textes_et_options_obsoletes_absents(self):
        html = render()
        self.assertNotIn('restriction REST', html)
        self.assertNotIn('sg-profile', html)
        self.assertIn('wc-api/callback', html)
        self.assertIn('data-sgw-line="8G-UA-003"', html)

    def test_reenregistrement_signale_uniquement_si_necessaire(self):
        self.assertIn('À réenregistrer', render(pending=True))
        self.assertNotIn('À réenregistrer', render(pending=False))

    def test_activite_panneau_lateral(self):
        html = render(tab='activity', events=[{'date': '2026-11-23T08:27:26+0000', 'domaine': 'exemple.fr', 'ip': '8.8.8.8',
                                               'regle': '8G-QS-007', 'nom': 'Balises', 'methode': 'POST', 'url': '/x'}])
        self.assertIn('class="sgw-drawer"', html)
        self.assertIn('exc_method=POST', html)


class Script(unittest.TestCase):
    def test_sans_html_dynamique_ni_reseau(self):
        js = (ROOT / 'panel' / 'ui.js').read_text()
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'fetch(', 'XMLHttpRequest', 'eval('):
            self.assertNotIn(forbidden, js)
        self.assertIn('textContent', js)

    def test_styles_isoles(self):
        css = (ROOT / 'panel' / 'style.css').read_text()
        self.assertNotIn('@import', css)
        self.assertNotIn('fonts.googleapis', css)
        for line in css.splitlines():
            line = line.strip()
            if line.endswith('{') and not line.startswith(('@', '.sgw', '.toolbar', 'from', 'to')):
                self.fail('Sélecteur non isolé : ' + line)
        self.assertIn('.sgw.sgw-theme-dark', css)
        self.assertIn('var(--color-text-link', css)



class JournalHestia(unittest.TestCase):
    def _apply(self, returncode):
        calls = []
        def fake_run(args):
            calls.append(args)
            return SimpleNamespace(returncode=returncode, stderr='refus', stdout='')
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            (folder / 'apache2.conf').write_text('IncludeOptional x/apache2.conf_*\n')
            with patch.object(sg8g, 'root_required'), patch.object(sg8g, 'assert_domain', return_value=folder), \
                 patch.object(sg8g, 'RULES', ROOT / 'app' / '8g.rules'), patch.object(sg8g, 'install_logs'), \
                 patch.object(sg8g, 'run', side_effect=fake_run), patch.object(sg8g, 'hestia_log') as log:
                try:
                    sg8g._apply_locked('demo', 'demo.fr', list(sg8g.DEFAULT_OPTIONS), False)
                except RuntimeError:
                    pass
        return log, calls

    def test_action_tracee_apres_succes(self):
        log, calls = self._apply(0)
        log.assert_called_once()
        self.assertEqual('demo', log.call_args[0][0])
        self.assertIn('demo.fr', log.call_args[0][1])
        self.assertEqual(['/usr/bin/systemctl', 'reload', 'apache2'], calls[1])

    def test_aucune_trace_si_echec(self):
        log, _ = self._apply(1)
        log.assert_not_called()

    def test_echec_du_journal_sans_effet(self):
        with patch.object(sg8g, 'run', side_effect=OSError('absent')), \
             patch.object(sg8g.Path, 'is_file', return_value=True):
            sg8g.hestia_log('demo', 'message')  # ne lève rien


class Nettoyage(unittest.TestCase):
    def test_fonctions_et_fichiers_retires(self):
        self.assertFalse(hasattr(sg8g, 'logs'))
        self.assertFalse((ROOT / 'REVUE_ET_BENCHMARK.md').exists())
        src = (ROOT / 'app' / 'sg8g.py').read_text()
        self.assertNotIn("'hosts': list(hestia_hosts", src)
        self.assertIn('python3 -I /usr/local/lib/smallguard8g/sg8g.py', (ROOT / 'install.sh').read_text())


if __name__ == '__main__':
    unittest.main()
