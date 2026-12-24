# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.49 : régénération en lot, échappement des pages, conventions du dépôt."""
import importlib.util
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RULES = ROOT / 'app' / '8g.rules'
OPTIONS = [o for o in sg8g.DEFAULT_OPTIONS if o != 'trace'] + ['xframe']
SKIPS = ['8G-QS-019', '8G-QS-040', '8G-RH-001', '8G-UA-003']
EXCEPTION = {'rule': 'SG-SQLI', 'method': 'GET', 'path': '/a'}


class Reapplication(unittest.TestCase):
    """Trois domaines réellement écrits sur disque ; seuls les services et l'inventaire HestiaCP sont simulés."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.calls, self.refuse, self.reload_code = [], None, 0
        for target, value in (('RULES', RULES), ('LOCK', self.tmp / 'lock')):
            self.start(patch.object(sg8g, target, value))
        for target in ('root_required', 'install_logs', 'hestia_log'):
            self.start(patch.object(sg8g, target))
        self.start(patch.object(sg8g, 'assert_domain', side_effect=lambda user, domain: self.tmp / domain))
        self.start(patch.object(sg8g, 'domain_list', side_effect=self.inventory))
        self.start(patch.object(sg8g, 'run', side_effect=self.fake_run))
        self.start(patch.object(sg8g, 'hestia_hosts', return_value=('a.test',)))
        for domain in ('a.test', 'b.test', 'c.test'):
            self.write(domain, '0.4.43')
        self.calls.clear()

    def start(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def inventory(self):
        return [dict(user='u', domain=f.name, **sg8g.config_info(f)) for f in sorted(self.tmp.iterdir()) if f.is_dir()]

    def write(self, domain, version, active=True):
        folder = self.tmp / domain
        folder.mkdir(exist_ok=True)
        (folder / 'apache2.conf').write_text('IncludeOptional x/apache2.conf_*\n')
        (folder / 'apache2.ssl.conf').write_text('IncludeOptional x/apache2.ssl.conf_*\n')
        if active:
            with patch.object(sg8g, 'GENERATOR_VERSION', version), redirect_stdout(io.StringIO()):
                sg8g._apply_locked('u', domain, OPTIONS, False, ['REF'], SKIPS, [EXCEPTION])

    def content(self, domain):
        return [p.read_bytes() for p in sg8g.get_paths(self.tmp / domain)]

    def fake_run(self, args):
        self.calls.append([str(a) for a in args])
        if args[-1] == 'configtest' and self.refuse:
            path = self.tmp / self.refuse / 'apache2.conf_smallguard8g'
            if 'SG8G_GENERATOR=' + sg8g.GENERATOR_VERSION in path.read_text():
                return SimpleNamespace(returncode=1, stdout='', stderr='Syntax error')
        if args[1:2] == ['reload']:
            return SimpleNamespace(returncode=self.reload_code, stdout='', stderr='')
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    def test_un_seul_controle_et_un_seul_rechargement(self):
        before = {i['domain']: i for i in self.inventory()}
        report = sg8g.reapply()
        self.assertEqual({'done': ['u/a.test', 'u/b.test', 'u/c.test'], 'failed': [], 'review': []}, report)
        self.assertEqual([['/usr/sbin/apache2ctl', 'configtest'], ['/usr/bin/systemctl', 'reload', 'apache2']], self.calls)
        for item in self.inventory():
            self.assertEqual(sg8g.GENERATOR_VERSION, item['generator_version'])
            self.assertFalse(item['needs_reapply'])
            for key in ('options', 'skip', 'skip_rules', 'exceptions'):
                self.assertEqual(before[item['domain']][key], item[key], key)
        self.assertEqual({'done': [], 'failed': [], 'review': []}, sg8g.reapply())

    def test_domaine_refuse_isole(self):
        self.refuse, before = 'b.test', self.content('b.test')
        report = sg8g.reapply()
        self.assertEqual(['u/a.test', 'u/c.test'], report['done'])
        self.assertEqual(['u/b.test'], [f['domain'] for f in report['failed']])
        self.assertIn('Syntax error', report['failed'][0]['error'])
        self.assertEqual(before, self.content('b.test'))

    def test_rechargement_refuse_tout_est_remis_en_etat(self):
        before = {d: self.content(d) for d in ('a.test', 'b.test', 'c.test')}
        self.reload_code = 1
        self.assertEqual(3, len(sg8g.reapply()['failed']))
        self.assertEqual(before, {d: self.content(d) for d in before})

    def test_service_muet_pendant_la_remise_en_etat(self):
        before = self.content('a.test')
        with patch.object(sg8g, 'run', side_effect=subprocess.TimeoutExpired('apache2ctl', 120)):
            with self.assertRaises(subprocess.TimeoutExpired):
                sg8g._apply_locked('u', 'a.test', [], True)
        self.assertEqual(before, self.content('a.test'))

    def test_liste_ne_change_rien(self):
        before = self.content('a.test')
        self.assertEqual(['u/a.test', 'u/b.test', 'u/c.test'], sg8g.reapply(list_only=True)['done'])
        self.assertEqual(([], before), (self.calls, self.content('a.test')))

    def test_tous_meme_a_jour(self):
        sg8g.reapply()
        self.assertEqual([], sg8g.reapply()['done'])
        self.assertEqual(3, len(sg8g.reapply(everything=True)['done']))

    def test_domaines_laisses_a_l_administrateur(self):
        self.write('vieux.test', '0.4.18')
        self.write('libre.test', '', active=False)
        sg8g.get_paths(self.tmp / 'c.test')[1].unlink()
        report = sg8g.reapply()
        self.assertEqual(['u/a.test', 'u/b.test'], report['done'])
        self.assertEqual(['u/c.test', 'u/vieux.test'], [r['domain'] for r in report['review']])
        self.assertFalse(sg8g.get_paths(self.tmp / 'libre.test')[0].exists())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(1, sg8g.print_reapply(report, False))
        self.assertIn('2 domaine(s) régénéré(s), 0 échec(s), 2 à voir', out.getvalue())

    def test_script_transmet_a_la_commande(self):
        cli = self.tmp / 'cli.sh'
        cli.write_text('#!/bin/sh\nprintf "%s " "$@"\n')
        cli.chmod(0o755)
        run = subprocess.run(['bash', str(ROOT / 'reapply-all.sh'), '--all'], capture_output=True, text=True, timeout=10,
                             env={'PATH': '/usr/bin:/bin', 'SG8G_CLI': str(cli)})
        self.assertEqual('reapply --all ', run.stdout)


class Moteur(unittest.TestCase):
    def test_delai_des_services(self):
        with patch.object(sg8g.subprocess, 'run') as run:
            sg8g.run(['/usr/sbin/apache2ctl', 'configtest'])
            sg8g.run(['/usr/local/hestia/bin/v-list-users', 'json'])
        self.assertEqual([120, 30], [c.kwargs['timeout'] for c in run.call_args_list])

    def test_versions(self):
        self.assertEqual((0, 4, 9), sg8g.version_tuple('0.4.9'))
        self.assertLess(sg8g.version_tuple('0.4.9'), sg8g.version_tuple('0.4.10'))
        for value in ('', '0.4', '1.0.0', '0.4.x'):
            self.assertIsNone(sg8g.version_tuple(value))


class Pages(unittest.TestCase):
    # Expressions affichées sans sg8gEscape() : entiers, formateurs numériques et textes fixes du plugin.
    SAFE = re.compile(r'^(sg8gEscape\(|rawurlencode\(|json_encode\(|\(int\)|count\(|round\(|max\(|min\(|in_array\('
                      r'|\$sgFmt\(|\$sgBNum\(|\$sgExpr\()')
    FIXED = {'$n', '$m', '$v', '$count', '$max', '$left', '$share', '$active', '$state', '$selState', '$icon', '$tag', '$kind', '$bad', '$sgB',
             '$sgCount8G', '$sgCountOwn', '$sgCountActive', '$statTotal', '$sgBLState', '$sgBLLabel', '$sgBLabel'}

    # Relues une à une : comparaisons entre textes fixes et compteurs calculés par la page.
    REVIEWED = ("($row['until'] ?? null) ===", '$sgBNetTotal', "($pending['reapply_reason'] ??", '$sgListMode', '$statMax ===',
                "$sgSiteScope ? sg8gEscape((string) ($t['rule']", '$sgActiveFilters ?', '$sgFilterDomain===$d?',
                "!isset($event['detecte'])", '$ok === null ?')

    def test_toute_donnee_affichee_est_echappee(self):
        """Un <?= ?> affiche une donnée échappée, un nombre, une valeur fixe ou un choix entre deux textes."""
        for page in sorted((ROOT / 'panel').glob('*.php')):
            for expr in re.findall(r'<\?=\s*(.*?)\s*\?>', page.read_text(encoding='utf-8'), re.S):
                if expr.startswith(self.REVIEWED) or self.SAFE.match(expr) or expr.split(' ')[0] in self.FIXED and ' . $' not in expr:
                    continue
                self.assertRegex(expr, r' \? ', page.name + ' : ' + expr)
                for branch in re.split(r' \?\?? | : ', expr)[1:]:
                    leftover = re.sub(r"'[^']*'", '', branch)
                    leftover = re.sub(r'(sg8gEscape|rawurlencode|\$sgFmt|\$sgBNum|round|count|max|min)\(.*', '', leftover)
                    leftover = re.sub(r'\(int\) ?\$\w+|\$\w+ (?:[<>]=?|[!=]==?) ', '', leftover)
                    self.assertNotIn('$', leftover, page.name + ' : ' + expr)


class Depot(unittest.TestCase):
    def test_commande_au_format_hestiacp(self):
        text = (ROOT / 'install.sh').read_text()
        wrapper = text.split("<<'EOF'\n", 1)[1].split('\nEOF', 1)[0].splitlines()
        self.assertEqual('#!/bin/sh', wrapper[0])
        for line, prefix in zip(wrapper[1:5], ('# info: ', '# options: ', '#', '# example: v-smallguard8g ')):
            self.assertTrue(line.startswith(prefix), line)
        self.assertEqual('exec /usr/bin/python3 -I /usr/local/lib/smallguard8g/sg8g.py "$@"', wrapper[-1])

    def test_fichiers_publies_et_desinstalles(self):
        install, uninstall = (ROOT / 'install.sh').read_text(), (ROOT / 'uninstall.sh').read_text()
        for page in (ROOT / 'panel').iterdir():
            self.assertIn('publish "$SOURCE/panel/' + page.name + '"', install)
            if page.name != 'menu.php':
                self.assertIn(page.name, uninstall)

    def test_liste_des_regles_a_jour(self):
        spec = importlib.util.spec_from_file_location('rules_doc', ROOT / 'tools' / 'rules_doc.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(sg8g, 'RULES', RULES):
            self.assertEqual(module.document(), (ROOT / 'docs' / 'rules.md').read_text(encoding='utf-8'))

    def test_documentation_dans_les_deux_langues(self):
        names = [sorted(p.name for p in (ROOT / 'docs' / lang).glob('*.md')) for lang in ('en', 'fr')]
        self.assertEqual(names[0], names[1])
        for name in names[0]:
            counts = [(ROOT / 'docs' / lang / name).read_text(encoding='utf-8') for lang in ('en', 'fr')]
            for mark in ('\n## ', '\n|', '\n```'):
                self.assertEqual(counts[0].count(mark), counts[1].count(mark), name + mark)

    def test_scripts_et_liens_de_la_documentation(self):
        for doc in [*ROOT.glob('*.md'), *(ROOT / 'docs').rglob('*.md')]:
            text = doc.read_text(encoding='utf-8')
            # Le droit d'exécution se perd dans un envoi depuis Windows ou le navigateur : toujours « bash script.sh ».
            self.assertNotRegex(text, r'(?m)(?:^|[\s`])\./[a-z-]+\.sh', doc.name)
            for link in re.findall(r'\]\(([^)#\s]+)(?:#[^)]*)?\)|<img src="([^"]+)"', text):
                target = link[0] or link[1]
                if not re.match(r'[a-z]+:', target) and not target.startswith('../../'):
                    self.assertTrue((doc.parent / target).exists(), doc.name + ' → ' + target)


if __name__ == '__main__':
    unittest.main()
