# SPDX-License-Identifier: GPL-3.0-or-later
"""V0.4.5 : modale du journal, sécurité HTML, ergonomie et compatibilité."""
import html.parser
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class EventParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.images = []
        self.buttons = []
        self.dialogs = []
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == 'img': self.images.append(d)
        if tag == 'button' and 'data-sgw-open-log' in d: self.buttons.append(d)
        if tag == 'dialog': self.dialogs.append(d)


def render_test_page():
    payload = '/test/<img src=x onerror=alert(1)>" & \' \\'
    values = {
        'date': '2026-11-23T08:27:26+0000',
        'domaine': 'example.test',
        'ip': '198.51.100.17',
        'regle': 'SG-WP-XMLRPC',
        'nom': 'WordPress <script>alert(1)</script>',
        'methode': 'GET',
        'url': payload,
    }
    php = r'''
    function sg8gEscape(mixed $value): string { return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
    $_SESSION=['token'=>'jeton_test'];
    $sgEngine=['ready'=>true,'version'=>'1.5','signature_count'=>122];
    $sgAdmin=true; $sgDefaults=[]; $sgRecommendedSkipped=[];
    $sgSelected=['user'=>'admin','domain'=>'example.test','active'=>true,'options'=>[],'skip'=>[]];
    $sgOptions=[]; $sgGroups=[]; $sgCatalogue=[];
    $sgAll=[['user'=>'admin','domain'=>'example.test','active'=>true]];
    $sgLookup=['admin/example.test'=>['user'=>'admin','domain'=>'example.test']];
    $sgTab='activity'; $sgError=''; $sgSuccess=''; $sgDiagnostic=[];
    $sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=''; $sgFilterRule='';
    $sgFilterSince=''; $sgFilterUntil='';
    $sgEvents=json_decode(''' + json.dumps(json.dumps([values])) + r''', true);
    require ''' + json.dumps(str(ROOT/'panel/view.php')) + ';'
    result = subprocess.run(['php','-r',php], capture_output=True, text=True, check=True)
    return result.stdout, values


@unittest.skipUnless(shutil.which('php'), 'PHP non disponible')
class TestLogModal(unittest.TestCase):
    def test_un_seul_dialogue_et_bouton_par_evenement(self):
        page, _ = render_test_page()
        p = EventParser()
        p.feed(page)
        self.assertEqual(len(p.dialogs), 1)
        self.assertEqual(p.dialogs[0]['id'], 'sgw-log-dialog')
        self.assertEqual(len(p.buttons), 1)
        self.assertEqual(p.buttons[0]['aria-haspopup'], 'dialog')

    def test_valeurs_malveillantes_echappees(self):
        page, values = render_test_page()
        p = EventParser()
        p.feed(page)
        self.assertEqual(len(p.images), 0)  # Une URL attaquante ne génère pas de balise.
        self.assertEqual(p.buttons[0]['data-url'], values['url'])
        self.assertEqual(p.buttons[0]['data-name'], values['nom'])
        self.assertEqual(p.buttons[0]['data-exception-url'], '')
        self.assertNotIn('<script>alert(1)</script>', page)

    def test_dates_francaises_et_details_existants(self):
        page, _ = render_test_page()
        self.assertIn('data-date="23/11/2026 08:27:26"', page)
        self.assertIn('data-date-raw="2026-11-23T08:27:26+0000"', page)
        self.assertIn('Préparer une exception', page)
        self.assertIn('Bloqué · HTTP 403', page)

    def test_pas_de_modification_moteur_8g(self):
        self.assertEqual((ROOT/'app/8g.rules').stat().st_size, 17019)
        js=(ROOT/'panel/ui.js').read_text(encoding='utf-8')
        self.assertIn('.textContent =', js)
        self.assertIn('dialog.showModal()', js)
        self.assertIn('dialog.close()', js)
        self.assertNotIn('innerHTML', js)


if __name__ == '__main__':
    unittest.main()
