#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
"""Écrit docs/rules.md depuis le catalogue du moteur (à relancer après toute modification de règle)."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

FAMILIES = {'SMALLGUARD': 'Firewall Rules by SmallGuard', 'FILES': 'Fichiers et secrets', 'CMS': 'WordPress et PrestaShop',
            'AI': 'Robots IA', 'SERVER': 'Serveur', 'HEADERS': 'En-têtes et directives'}
GROUPS = {'QS': 'Paramètres', 'URI': 'Chemin', 'UA': 'User-Agent', 'RH': 'Nom DNS distant', 'REF': 'Referer', 'METHOD': 'Méthode'}


def document():
    sg8g.RULES = ROOT / 'app' / '8g.rules'
    rows = sg8g.rules_catalogue(sg8g.load_rules())
    own = [r for r in rows if r.get('family') != '8G']
    out = ['# Règles / Rules', '',
           '> Fichier généré par `python3 tools/rules_doc.py`, ne pas modifier. / Generated file, do not edit.', '',
           f'{len(rows)} règles : {len(rows) - len(own)} signatures 8G v1.5 et {len(own)} règles SmallGuard. '
           'L’expression Apache de chaque règle se lit dans l’onglet **Catalogue** ou par `v-smallguard8g catalogue`.', '',
           'Colonne « Défaut » : active dès l’activation du domaine. Une option se change dans l’onglet **Protection** ; '
           'une signature 8G se désactive dans les réglages avancés.']
    for family, title in FAMILIES.items():
        out += ['', '## ' + title, '', '| Règle | Rôle | Option | Défaut |', '|---|---|---|---|']
        for row in own:
            if row['family'] == family:
                options = [o.strip() for o in re.split(r'[,|]', row.get('option') or '') if o.strip()]
                default = 'oui' if set(options) & set(sg8g.DEFAULT_OPTIONS) or not options else 'non'
                out.append('| `{}` | {} | {} | {} |'.format(row['id'], row['name'].replace('|', '\\|'),
                                                           ', '.join('`' + o + '`' for o in options) or '—', default))
    for group, title in GROUPS.items():
        out += ['', '## 8G — ' + title, '', '| Signature | Vise | Défaut |', '|---|---|---|']
        out += ['| `{}` | {} | {} |'.format(r['id'], r['name'].replace('|', '\\|'), 'non' if r['id'] in sg8g.DEFAULT_SKIP_RULES else 'oui')
                for r in rows if r.get('family') == '8G' and r['group'] == group]
    return '\n'.join(out) + '\n'


if __name__ == '__main__':
    (ROOT / 'docs' / 'rules.md').write_text(document(), encoding='utf-8')
