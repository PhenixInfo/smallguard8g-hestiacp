# SPDX-License-Identifier: GPL-3.0-or-later
"""Recette V0.4.15 : robots IA découpés (entraînement / recherche), Ultimate AI Block List v1.8."""
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app'))
import sg8g

RAW = (ROOT / 'app' / '8g.rules').read_text(encoding='ascii')
IA = {
    'GPTBot': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)',
    'ClaudeBot': 'Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
    'CCBot': 'CCBot/2.0 (https://commoncrawl.org/faq/)',
    'Bytespider': 'Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)',
    'Amazonbot': 'Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)',
    'meta-externalagent': 'meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)',
}
RECHERCHE = {
    'OAI-SearchBot': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot',
    'ChatGPT-User': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot',
    'Claude-User': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)',
    'Claude-SearchBot': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)',
    'PerplexityBot': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)',
    'Perplexity-User': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)',
    'MistralAI-User': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)',
    'Amzn-SearchBot': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-SearchBot/0.1) Chrome/119.0.6045.214 Safari/537.36',
    'DuckAssistBot': 'DuckAssistBot/1.2; (+http://duckduckgo.com/duckassistbot.html)',
    'Meta-ExternalFetcher': 'Mozilla/5.0 (compatible; Meta-ExternalFetcher/1.0; +https://developers.facebook.com/docs/sharing/webmasters/crawler)',
}
LEGITIMES = {
    'Chrome': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Safari iOS': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
    'Quark': 'Mozilla/5.0 (Linux; U; Android 13; zh-CN) AppleWebKit/537.36 Chrome/100.0 Quark/7.4.5.680 Mobile Safari/537.36',
    'WeChat PC': 'Mozilla/5.0 (Windows NT 10.0) Chrome/81.0 MicroMessenger/7.0.20 WindowsWechat(0x63090c11)',
    'Aperçu Facebook': 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
    'Aperçu iMessage': 'Mozilla/5.0 (Macintosh) Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0',
    'Applebot': 'Mozilla/5.0 (Macintosh) Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)',
    'CloudFront': 'Amazon CloudFront',
    'Route 53': 'Amazon-Route53-Health-Check-Service (ref 1; report http://amzn.to/1vsZADi)',
    'Azure TM': 'Azure Traffic Manager Endpoint Monitor',
    'Klaviyo': 'Klaviyo/1.0',
    'Googlebot': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Stripe': 'Stripe/1.0 (+https://stripe.com/docs/webhooks)',
    'PayPal IPN': 'PayPal IPN ( https://www.paypal.com/ipn )',
}


def search_match(ua):
    return re.search('(' + '|'.join(sg8g.AI_SEARCH_BOTS) + ')', ua, re.I) is not None


def conditions_match(ua):
    """Option ai_bots évaluée comme mod_rewrite : garde recherche IA, puis chaîne [OR]."""
    if search_match(ua):
        return False
    for line in sg8g.ai_bot_conditions():
        pattern = re.match(r'RewriteCond %\{HTTP_USER_AGENT\} (\(.*\)) \[NC(?:,OR)?\]$', line).group(1)
        if re.search(pattern.replace('\\ ', ' '), ua, re.I):
            return True
    return False


class Source(unittest.TestCase):
    def test_liste_reprise_a_l_identique(self):
        tokens = [t for g in sg8g.AI_BOTS_GROUPS for t in g.split('|')]
        self.assertEqual(22, len(sg8g.AI_BOTS_GROUPS))
        self.assertEqual(422, len(tokens))
        self.assertEqual(len(tokens), len(set(tokens)))
        self.assertTrue(set(sg8g.AI_BOTS_REMOVED) <= set(tokens))
        self.assertIn('v1.8 20260105', sg8g.AI_BOTS_SOURCE)

    def test_lignes_apache_courtes_et_chaine_or(self):
        lines = sg8g.ai_bot_conditions()
        self.assertTrue(all(len(line) < 1000 for line in lines))
        self.assertTrue(all(line.endswith('[NC,OR]') for line in lines[:-1]))
        self.assertTrue(lines[-1].endswith('[NC]'))
        joined = '\n'.join(lines)
        for removed in sg8g.AI_BOTS_REMOVED:
            self.assertNotRegex(joined, r'[(|]' + re.escape(removed) + r'[|)]')
        self.assertIn('|Amazonbot)', joined)


class Filtrage(unittest.TestCase):
    def test_robots_ia_bloques(self):
        for name, ua in IA.items():
            with self.subTest(name):
                self.assertTrue(conditions_match(ua))

    def test_recherche_ia_hors_ai_bots_mais_dans_ai_search(self):
        for name, ua in RECHERCHE.items():
            with self.subTest(name):
                self.assertFalse(conditions_match(ua))
                self.assertTrue(search_match(ua))

    def test_recherche_ia_sans_robots_d_entrainement(self):
        for name, ua in list(IA.items()) + list(LEGITIMES.items()):
            with self.subTest(name):
                self.assertFalse(search_match(ua))

    def test_visiteurs_et_services_epargnes(self):
        for name, ua in LEGITIMES.items():
            with self.subTest(name):
                self.assertFalse(conditions_match(ua))


class Generation(unittest.TestCase):
    def render(self, options, exceptions=()):
        return sg8g.render(RAW, options, exceptions=exceptions)

    def test_options_facultatives(self):
        for option in ('ai_bots', 'ai_search'):
            self.assertIn(option, sg8g.ALL_OPTIONS)
            self.assertNotIn(option, sg8g.DEFAULT_OPTIONS)
        conf = self.render(list(sg8g.DEFAULT_OPTIONS))
        self.assertNotIn('SG-AI-BOT', conf)
        self.assertNotIn('SG-AI-SEARCH', conf)

    def test_options_independantes(self):
        search_only = self.render(['ai_search'])
        self.assertIn('RewriteRule ^ - [F,L,E=SG_RULE:SG-AI-SEARCH,E=SG_MATCH:%0]', search_only)
        self.assertNotIn('SG-AI-BOT', search_only)
        block = search_only[search_only.index('# Recherche et assistants IA'):]
        self.assertIn(r'!^/(robots\.txt$|\.well-known/)', block)
        bots_only = self.render(['ai_bots'])
        self.assertNotIn('SG-AI-SEARCH', bots_only)
        self.assertIn('RewriteCond %{HTTP_USER_AGENT} !(OAI-SearchBot|', bots_only)

    def test_bloc_genere_et_gardes(self):
        conf = self.render(list(sg8g.DEFAULT_OPTIONS) + ['ai_bots'])
        block = conf[conf.index('# Robots IA'):]
        block = block[:block.index('RewriteRule ^ - [F,L,E=SG_RULE:SG-AI-BOT,E=SG_MATCH:%0]')]
        self.assertIn(r'RewriteCond %{REQUEST_URI} !^/(robots\.txt$|\.well-known/) [NC]', block)
        self.assertIn('RewriteCond %{HTTP_USER_AGENT} !^WordPress/ [NC]', block)
        self.assertIn('# SG8G_OPTIONS=', conf)
        self.assertIn('ai_bots', conf.split('# SG8G_OPTIONS=')[1].split('\n')[0])
        # Le saut des redirections internes compte la nouvelle RewriteRule.
        count = int(re.search(r'REDIRECT_STATUS\} \.\nRewriteRule \^ - \[S=([0-9]+)\]', conf).group(1))
        body = conf.split('[S=' + str(count) + ']', 1)[1]
        self.assertEqual(count, sum(l.lstrip().startswith('RewriteRule ') for l in body.splitlines()))

    def test_exception_par_chemin(self):
        conf = self.render(['ai_bots'], [{'rule': 'SG-AI-BOT', 'method': 'GET', 'path': '/feed/'}])
        self.assertIn('RewriteCond %{REQUEST_URI} ^/feed/$ [NC]', conf)
        self.assertIn('SG-AI-BOT', sg8g.RULE_NAMES)
        self.assertIn('SG-AI-SEARCH', sg8g.RULE_NAMES)

    def test_cli_accepte_l_option(self):
        out = subprocess.run([sys.executable, '-I', str(ROOT / 'app' / 'sg8g.py'), 'enable', '--help'],
                             capture_output=True, text=True, check=False).stdout
        self.assertIn('ai_bots', out)
        self.assertIn('ai_search', out)

    def test_auto_ban_n_inclut_pas_les_robots_ia(self):
        # Blocage par User-Agent : pas de bannissement d'IP (plages partagées des clouds).
        autoban = (ROOT / 'panel' / 'autoban.php').read_text(encoding='utf-8')
        self.assertNotIn('SG-AI-', autoban)


class Panneau(unittest.TestCase):
    def test_option_presentee(self):
        index = (ROOT / 'panel' / 'index.php').read_text(encoding='utf-8')
        view = (ROOT / 'panel' / 'view.php').read_text(encoding='utf-8')
        self.assertIn("'ai_bots' => 'Robots IA : entraînement", index)
        self.assertIn("'ai_search' => 'Robots IA : recherche", index)
        self.assertIn("'ai_search' => ['bots'", view)
        self.assertNotIn('Au choix', view)
        self.assertIn("'bots' => ['Robots IA'", view)
        self.assertIn("'ai_bots' => ['bots'", view)
        order = re.findall(r"^    '([a-z]+)' => \['", view[view.index('$sgGroupMeta = ['):view.index('$sgOptionMeta')], re.M)
        self.assertEqual(['cms', 'smallguard', 'files', 'bots', 'headers', 'server', 'performance'], order)

    def test_carte_configurations_comme_les_autres_indicateurs(self):
        view = (ROOT / 'panel' / 'view.php').read_text(encoding='utf-8')
        # V0.4.45 : même composant pour les quatre chiffres (kpis.php).
        self.assertIn("'label' => 'configurations à jour'", view)
        self.assertNotIn('sgw-summary', view)


if __name__ == '__main__':
    unittest.main()
