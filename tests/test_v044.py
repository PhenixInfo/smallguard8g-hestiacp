# SPDX-License-Identifier: GPL-3.0-or-later
"""Vérifie le format français des dates sans altération des journaux."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('php'), 'PHP indisponible')
class TestDatesFrancaises(unittest.TestCase):
    def test_affichage_horodatage(self):
        view = (ROOT / 'panel/view.php').read_text(encoding='utf-8')
        helper = 'function sg8gDateFr' + view.split('function sg8gDateFr', 1)[1].split('$selectedKey =', 1)[0]
        raw_dates = [
            '2026-11-23T08:27:26+0000',
            '2026-11-23T08:27:26+0200',
            '2026-02-30T08:27:26+0000',
            '<script>alert(1)</script>',
            '',
        ]
        php_code = helper + '\n' + 'echo json_encode(array_map(\'sg8gDateFr\', json_decode(' + json.dumps(json.dumps(raw_dates)) + ', true)));'
        result = subprocess.run(['php', '-r', php_code], text=True, capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout), [
            '23/11/2026 08:27:26',
            '23/11/2026 08:27:26',
            '2026-02-30T08:27:26+0000',
            '<script>alert(1)</script>',
            '',
        ])

    def test_sortie_echappee_et_horodatage_original(self):
        view = (ROOT / 'panel/view.php').read_text(encoding='utf-8')
        self.assertIn('sg8gEscape(sg8gDateFr($event[\'date\'] ?? \'\'))', view)
        self.assertIn('datetime="<?= sg8gEscape($event[\'date\'] ?? \'\') ?>"', view)
        self.assertNotIn('->setTimezone(', view)


if __name__ == '__main__':
    unittest.main()
