# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.13 : consultation AbuseIPDB, XSS et migration sans changement Apache."""
import html.parser
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HTMLLinks(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.anchors = []
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == 'a':
            self.anchors.append(data)
        if tag == 'button' and 'data-sgw-open-log' in data:
            self.buttons.append(data)


def render_activity(events):
    php = r'''<?php
        function sg8gEscape($v) { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
        $_SESSION=['token'=>'jeton'];
        $sgEngine=['ready'=>true,'version'=>'1.5','signature_count'=>121];
        $sgAdmin=true; $sgDefaults=[]; $sgRecommendedSkipped=[];
        $sgSelected=['user'=>'admin','domain'=>'example.test','active'=>true,'options'=>[],'skip'=>[]];
        $sgOptions=[]; $sgGroups=[]; $sgCatalogue=[];
        $sgAll=[$sgSelected]; $sgLookup=['admin/example.test'=>$sgSelected];
        $sgTab='activity'; $sgError=''; $sgSuccess=''; $sgDiagnostic=[]; $sgVersion='0.4.13';
        $sgFilterDomain=''; $sgFilterUrl=''; $sgFilterIp=''; $sgFilterRule='';
        $sgFilterSince=''; $sgFilterUntil='';
        $sgEvents=json_decode(''' + json.dumps(json.dumps(events)) + r''', true);
        require ''' + json.dumps(str(ROOT / 'panel' / 'view.php')) + ';'
    result = subprocess.run(['php'], input=php, capture_output=True, text=True, timeout=10)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout


class AbuseIPDB(unittest.TestCase):
    def test_public_private_and_invalid_ips(self):
        ips = ['9.9.9.9', '8.8.8.8', '2001:4860:4860::8888', '192.168.1.1',
               '127.0.0.1', '::1', '198.51.100.1', 'javascript:alert(1)',
               '9.9.9.9" onmouseover="alert(1)']
        events = [{'date':'2026-11-23T08:18:38+0000','ip':ip,'domaine':'example.test',
                   'regle':'SG-LEAK','nom':'Fichier sensible','methode':'GET','url':'/.env'}
                  for ip in ips]
        page = render_activity(events)
        parsed = HTMLLinks()
        parsed.feed(page)
        links = [a for a in parsed.anchors if a.get('href', '').startswith('https://www.abuseipdb.com/check/')]
        self.assertEqual(3, len(links))
        self.assertTrue(all(a.get('target') == '_blank' and a.get('rel') == 'noopener noreferrer' for a in links))
        self.assertIn('https://www.abuseipdb.com/check/9.9.9.9', [a['href'] for a in links])
        self.assertIn('https://www.abuseipdb.com/check/2001%3A4860%3A4860%3A%3A8888', [a['href'] for a in links])
        self.assertEqual(len(ips), len(parsed.buttons))
        for index, button in enumerate(parsed.buttons):
            self.assertEqual(button['data-ip'], ips[index])
            self.assertEqual(bool(button['data-abuse-url']), index < 3)
        self.assertNotIn('onmouseover="alert(1)"', page)
        self.assertIn('id="sgw-log-abuse"', page)

    def test_no_forced_reapply_for_previous_generator(self):
        spec = importlib.util.spec_from_file_location('sg8g_052',ROOT/'app'/'sg8g.py')
        sg8g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sg8g)
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            # V0.4.17 : en-têtes corrigés, les configurations antérieures sont à réenregistrer.
            for version, expected in [('0.4.10', True),('0.4.13', True),('0.4.16', True),('0.4.17', True),('0.4.18', True),('0.4.19', True),('0.4.20', True),('0.4.21', True),('0.4.22', True),('0.4.27', True), ('0.4.31', True), ('0.4.47', True), ('0.4.48', False)]:
                conf = '# SmallGuard 8G - Fichier généré, ne pas éditer\n# SG8G_GENERATOR=' + version + '\n'
                for path in sg8g.get_paths(parent):
                    path.write_text(conf)
                self.assertEqual(expected, sg8g.config_info(parent)['needs_reapply'],version)

    def test_only_approved_abuseipdb_url_in_javascript(self):
        js=(ROOT/'panel'/'ui.js').read_text()
        self.assertIn('abuseLink.setAttribute',js)
        self.assertIn('abuseLink.removeAttribute',js)
        self.assertNotIn('innerHTML',js)
        self.assertNotIn('fetch(',js)


if __name__ == '__main__':
    unittest.main()
