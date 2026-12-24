#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
"""SmallGuard 8G HestiaCP : gestion Apache minimale, sans dépendance externe."""
# ast, ipaddress, sqlite3 et zoneinfo sont importés à l'usage : le panneau lance la commande à chaque page.
import argparse
import base64
import binascii
import fcntl
import gzip
import hashlib
from contextlib import contextmanager, suppress
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache, partial
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

APP = Path('/usr/local/lib/smallguard8g')
RULES = APP / '8g.rules'
RULES_SHA256 = 'f06bd5c2b0b1a6a2c2806e9e87efa0b7c7c6df5ec47c553e7f11eb125506e704'
# Dernière version qui a changé les fichiers générés : un domaine enregistré avant est « à réenregistrer ».
# À relever à chaque modification des règles ou des en-têtes (historique dans CHANGELOG.md).
RULES_VERSION = (0, 4, 48)
LOCK = Path('/run/lock/smallguard8g.lock')
LOG = Path('/var/log/smallguard8g/blocked.log')
# Version unique partagée par le générateur, l'installateur et l'interface.
GENERATOR_VERSION = Path(__file__).with_name('VERSION').read_text(encoding='ascii').strip()
if not re.fullmatch(r'0\.[0-9]+\.[0-9]+', GENERATOR_VERSION):
    raise RuntimeError('Version SmallGuard invalide.')
# Extensions internationalisées comprises (.xn--p1ai…).
DOMAIN_RE = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])$')
# Même format que is_user_format_valid de HestiaCP : majuscules, chiffre initial et point admis.
USER_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]{0,30}[A-Za-z0-9])?')
# Un seul jeu de réglages pour tous les domaines (V0.4.21) : les règles WordPress et PrestaShop
# visent des chemins propres à ces CMS et ne rencontrent aucun trafic légitime ailleurs.
DEFAULT_OPTIONS = ['data_leak', 'indexes', 'nosniff', 'trace', 'referrer_policy', 'hide_powered_by',
                   'sg_core', 'sg_injections', 'cms']
ALL_OPTIONS = {'data_leak', 'indexes', 'nosniff', 'trace', 'referrer_policy', 'xframe', 'host_strict', 'ai_bots',
               'ai_search', 'sg_core', 'sg_injections', 'apache_decode', 'hide_powered_by', 'permissions_policy',
               'cms', 'wp_internal_php', 'empty_ua', 'block_pma',
               'static_cache', 'honeypot'}
# Cache navigateur : fichiers statiques qu'Apache sert lui-même (avec Nginx, ceux de PROXY_EXT
# sont déjà servis par Nginx avec « expires max »). Jamais PHP, HTML, JSON, XML ni documents.
STATIC_CACHE_EXT = ('apng|avif|bmp|cur|gif|ico|jfif|jpe?g|pjpe?g|pjp|png|svg|tiff?|webp'
                    '|eot|otf|ttf|woff2?|css|js|mjs'
                    '|aac|flac|m4a|mp3|og[agv]|opus|wav|3gp|avi|m4v|mkv|mov|mp4|mpe?g|webm')
STATIC_CACHE_MAX_AGE = 31536000
# Outils base de données de HestiaCP : alias global /etc/apache2/conf.d/*.inc, chargé par chaque VirtualHost.
HESTIA_CONF = Path('/usr/local/hestia/conf/hestia.conf')
DB_TOOLS = {'phpmyadmin': ('DB_PMA_ALIAS', Path('/etc/apache2/conf.d/phpmyadmin.inc')),
            'phppgadmin': ('DB_PGA_ALIAS', Path('/etc/apache2/conf.d/phppgadmin.inc'))}
# HestiaCP 1.10.11 et plus, avec nginx en proxy : phpMyAdmin et phpPgAdmin sont servis par nginx
# (location /alias), Apache ne voit plus ces requêtes. Le blocage passe alors aussi par nginx.
NGINX_DB_TOOLS = {'phpmyadmin': Path('/etc/nginx/conf.d/phpmyadmin.inc'),
                  'phppgadmin': Path('/etc/nginx/conf.d/phppgadmin.inc')}
NGINX_HEADER = '# SmallGuard 8G - Fichier généré (nginx), ne pas éditer'
DB_ALIAS_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
# Options CMS des versions à profils, regroupées dans « cms » à la lecture d'une ancienne configuration.
LEGACY_CMS_OPTIONS = {'wp_xmlrpc', 'wp_author', 'wp_upload_php', 'wp_private', 'wp_install', 'ps_upload_php', 'ps_private'}
METHODS = {'*', 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'}
# Deux signatures officielles sont trop générales pour les sites e-commerce.
# 8G-QS-019 bloque aussi « ... » (recherches) et « /// » (≈ 1 jeton base64/HMAC sur 600, retours
# de paiement) : SG-LFI reprend sa partie utile, la remontée « ../ », sur paramètres décodés.
# 8G-QS-039 cherche « wget » partout (≈ 1 jeton base64 sur 15 000) : SG-RCE en reprend les mots, bornés.
# 8G-QS-040 reste active (choix de l'exploitant, V0.4.33) : elle refuse aussi des recherches
# françaises avec apostrophe suivie de « set », « alter », « cast », « null », « script »…
# (« offre d'alternance ») ; à désactiver par domaine si un site en souffre.
DEFAULT_SKIP_RULES = ['8G-UA-003', '8G-RH-001', '8G-QS-019', '8G-QS-039']
MAX_EXCEPTIONS = 24
# L'heuristique SQLi ne convient pas à cette signature : elle cible des noms de scripts PHP.
RULE_LABEL_OVERRIDES = {'8G-URI-048': 'Accès à un script PHP ciblé par 8G'}
RULE_NAMES = {
    '8G-QS': 'Paramètres URL suspects',
    '8G-URI': 'Chemin de requête suspect',
    '8G-UA': 'Robot ou agent utilisateur suspect',
    '8G-RH': 'Nom DNS distant suspect',
    '8G-REF': 'Référent HTTP suspect',
    '8G-METHOD': 'Méthode HTTP suspecte',
    'SG-LEAK': 'Accès à un fichier sensible',
    'SG-BACKUP': 'Accès à une sauvegarde ou un journal privé',
    'SG-FILE-BACKUP': 'Sauvegarde de script ou configuration exposée',
    'SG-DB-DUMP': 'Export de base de données exposé',
    'SG-PROBE': 'Outil d’administration ou script suspect recherché',
    'SG-HOST': 'En-tête Host non autorisé',
    'SG-PMA': 'Accès à phpMyAdmin / phpPgAdmin bloqué',
    'SG-AI-BOT': 'Robot d’entraînement ou de collecte IA',
    'SG-AI-SEARCH': 'Robot de recherche ou assistant IA',
    'SG-SOURCE': 'Gabarit ou fichier source exposé',
    'SG-SCANNER': 'Scanner de vulnérabilités',
    'SG-PLATFORM': 'Sonde visant une autre plateforme',
    'SG-EMPTY-UA': 'User-Agent absent',
    'SG-WRAPPER': 'Wrapper PHP dangereux (expect, phar…)',
    'SG-ENCODING': 'Encodage URL invalide (contournement du décodage)',
    'SG-SQLI': 'Injection SQL',
    'SG-XSS': 'Script intersite (XSS)',
    'SG-RCE': 'Exécution de commande système',
    'SG-PHP': 'Injection de code ou d’objet PHP',
    'SG-LFI': 'Lecture de fichier système',
    'SG-SSTI': 'Injection de gabarit ou d’expression',
    'SG-SSRF': 'Requête vers un réseau interne ou cloud',
    'SG-CRLF': 'Injection d’en-tête HTTP',
    'SG-HEADERS': 'Injection dans le User-Agent, le Referer ou un cookie',
    'SG-WEBSHELL': 'Recherche d’une porte dérobée PHP connue',
    'SG-TRAP': 'Dossier piège visité',
    'SG-HIDDEN': 'Fichier ou dossier caché',
    'SG-PATH': 'Injection dans le chemin de l’URL',
    'SG-WP-INSTALL': 'Installateur WordPress',
    'SG-WP-USERS': 'Énumération des comptes WordPress',
    'SG-WP-INFO': 'Empreinte de version WordPress',
    'SG-WP-BATCH': 'API REST WordPress par lots sans connexion (wp2shell)',
    'SG-WP-UPGRADE': 'Dossier de mise à jour WordPress',
    'SG-PS-DEBUG': 'Outils de débogage Symfony / PrestaShop',
    'SG-PS-MODULE': 'Point d’entrée d’un module PrestaShop vulnérable',
    'SG-PS-PRIVATE': 'Répertoire interne PrestaShop',
    'SG-PS-UPLOAD': 'Script exécutable dans les uploads PrestaShop',
    'SG-WP-PRIVATE': 'Répertoire de sauvegarde WordPress',
    'SG-TRACE': 'Méthode TRACE / TRACK interdite',
    'SG-WP-XMLRPC': 'WordPress XML-RPC désactivé',
    'SG-WP-AUTHOR': 'Énumération de comptes WordPress',
    'SG-WP-UPLOAD': 'Script PHP dans les uploads WordPress',
    'SG-WP-ADMIN-INCLUDES': 'Accès direct aux fichiers internes wp-admin',
    'SG-WP-CORE-PHP': 'Accès direct PHP à wp-includes',
    'SG-WP-TINYMCE-PHP': 'PHP de traduction TinyMCE accessible directement',
    'SG-WP-THEME-COMPAT': 'Accès direct aux gabarits WordPress internes',
}
# Reconnaissance des anciennes signatures sans les proposer dans les nouvelles configurations.
LEGACY_RULE_NAMES = {
    'SG-WP-REST-USERS': 'Ancienne restriction REST WordPress (retirée)',
    '8G-COOKIE-001': 'Ancienne signature de cookie retirée (faux positifs)',
}
# Robots IA : Ultimate AI Block List v1.8 20260105 (Perishable Press), libre d'utilisation
# et de modification. https://perishablepress.com/ultimate-ai-block-list/#block-ai-via-apache
# Les 22 groupes Apache sont repris à l'identique (SHA256 du bloc source :
# e49f890310185cf917167b9da75b98d165654f893216f8b8c5bd9665b91e341d) ; mise à jour = remplacer les groupes.
AI_BOTS_SOURCE = 'Ultimate AI Block List v1.8 20260105'
AI_BOTS_GROUPS = (
    r'\.ai|-ai|_ai|ai\.|ai-|ai_|ai=|AddSearchBot|Agentic|AgentQL|Agent\ 3|Agent\ API|Agent-|AI\ Agent|AI\ Article\ Writer|AI\ Assistant|AI\ Chat|AI\ Content\ Detector|AI\ Detection|AI\ Dungeon',
    r'AI\ Journalist|AI\ Legion|AI\ RAG|AI\ Search|AI\ SEO\ Crawler|AI\ Training|AI\ Web|AI\ Writer|AI2|AIBot|aiHitBot|AIMatrix|Airesearch|AISearch|AITraining|Alexa|Alice\ Yandex|AliGenie|AliyunSec|Alpha\ AI',
    r'AlphaAI|Amazon|Amelia|AndersPinkBot|AndiBot|Anomura|Anonymous\ AI|Anthropic|AnyPicker|Anyword|Applebot|Aria\ AI|Aria\ Browse|Articoolo|Ask\ AI|Atlassian|AutoGen|Automated\ Writer|AutoML|Autonomous\ RAG',
    r'AutoRAG|Awario|AWS\ Trainium|Azure|BabyAGI|BabyCatAGI|BardBot|Basic\ RAG|Bedrock|Big\ Sur|Bigsur|Botsonic|Brightbot|Browser\ MCP\ Agent|Browser\ Use|BuddyBot|Bytebot|ByteDance|Bytespider|CarynAI',
    r'CatBoost|CC-Crawler|CCBot|Chai|Channel3Bot|Character|Charstar\ AI|Chatbot|Chatsonic|ChatUser|Chinchilla|Claude|ClearScope|Clearview|Cognitive\ AI|Cohere|Common\ Crawl|CommonCrawl|Compass|Content\ Harmony',
    r'Content\ King|Content\ Optimizer|Content\ Samurai|ContentAtScale|ContentBot|Contentedge|ContentShake|Conversion\ AI|Copilot|CopyAI|Copymatic|Copyscape|CoreWeave|Corrective\ RAG|Cotoyogi|CRAB|Crawl4AI|CrawlQ\ AI|Crawlspace|Crew\ AI',
    r'CrewAI|Crushon\ AI|Cypex|DALL-E|DarkBard|DarkBERT|DataFor|DataProvider|Datenbank\ Crawler|DeepAI|Deep\ AI|DeepL|DeepMind|Deep\ Research|DeepResearch|DeepSeek|Devin|Diffbot|Dolma|Doubao\ AI',
    r'DuckAssistBot|DuckDuckGo\ Chat|DuckDuckGo-Enhanced|Echobot|Echobox|Elixir|FacebookBot|FacebookExternalHit|Factset|Falcon|FIRE-1|Firebase|Firecrawl|Flyriver|Frase\ AI|FriendlyCrawler|Gato|Gemini|Gemma|Gen\ AI',
    r'GenAI|Generative|Genspark|Gentoo-chat|Ghostwriter|GigaChat|GLM|GodMode|Goose|GPT|Grammarly|Grendizer|Grok|Groq|GT\ Bot|GTBot|GTP|Hemingway\ Editor|Hetzner|Hugging',
    r'Hunyuan|Hybrid\ Search\ RAG|Hypotenuse\ AI|iAsk|IbouBot|ICC-Crawler|Ideogram|ImageGen|Imagen|ImagesiftBot|ImageSpider|img2dataset|imgproxy|INK\ Editor|INKforall|Instructor|IntelliSeek|Inferkit|ISSCyberRiskCrawler|Janitor\ AI',
    r'Jasper|Jenni\ AI|Julius\ AI|Kafkai|Kaggle|Kangaroo|Keyword\ Density\ AI|Kimi|Klaviyo|Knowledge|KomoBot|Kruti|KunatoCrawler|LAIONDownloader|LangChain|Langfuse|Language\ AI|Le\ Chat|Lensa|Leonardo',
    r'Lightpanda|LightRAG|LinerBot|LinkupBot|LLaMA|LCC|LLM|Local\ RAG\ Agent|Lovable|Magistral|magpie-crawler|MAI-Image|Manus|MarketMuse|MBZUAI|Meltwater|Meta-AI|Meta-External|Meta-Webindexer|Meta\ AI',
    r'MetaAI|MetaTagBot|Middleware|Midjourney|Mini\ AGI|MiniMax|Mintlify|Mistral|Mixtral|model-training|Molmo|Monica|Nano|Narrative|NeevaBot|netEstate|Neural\ Text|NeuralSEO|NinjaAI|NodeZero',
    r'NotebookLM|Nova\ Act|NovaAct|Nytheon|OAI-SearchBot|OAI\ SearchBot|OASIS|Olivia|OLM|Omgili|Onyx|Open\ AI|Open\ Interpreter|OpenAGI|OpenAI|OpenBot|OpenInterpreter|OpenPi|OpenRouter|OpenText\ AI',
    r'Operator|Outwrite|OVHcloud|Owlin|Page\ Analyzer\ AI|PaLM\ 2|PanguBot|Panscient|Paperlibot|Paraphraser\.io|peer39_crawler|Perflexity|Perplexity|Petal|Phind|PiplBot|Pixmo|Playwright|PoeBot|PoeSearchBot',
    r'Poggio|Poseidon|ProWritingAid|Proximic|PulsarRPA|Puppeteer|Python\ AI|Python\ lxml|PyTorch|Qualified|Quark|QuillBot|Qopywriter|Qwen|RAG\ Agent|RAG\ Azure\ AI|RAG\ Chatbot|RAG\ Database|RAG\ IS|RAG\ Pipeline',
    r'RAG\ Search|RAG\ with|RAG-|RAG_|Raptor|React\ Agent|Reasoning|Redis\ AI\ RAG|Reka\ Flash|Replicate|RobotSpider|RunPod|Rytr|SaplingAI|SBIntuitionsBot|Scala|Scalenut|Scrap|ScriptBook|Seekr',
    r'SEObot|SEO\ Content\ Machine|SEO\ Robot|SemrushBot|Sentibot|Serper|ShapBot|Sidetrade|Simplified\ AI|Sitefinity|Skydancer|Skyvern|SlickWrite|SmartBot|Sonic|Sora|Spider/2|SpiderCreator|Spin\ Rewrite|Spinbot',
    r'Stability|Stable\ Diffusion|StableDiffusionBot|Stagehand|Stealth|Sudowrite|SummalyBot|Super\ Agent|Superagent|SuperAGI|Surfer\ AI|Taiko|TavilyBot|TerraCotta|Text\ Blaze|TextCortex|Thinkbot|Thordata|TikTokSpider|Timpibot',
    r'Tinybird|Together|Traefik|Tulu|Tülu|TurnitinBot|TwinAgent|uAgents|UI-TARS|VelenPublicWebCrawler|Venus\ Chub\ AI|Vidnami\ AI|Vision\ RAG|WARDBot|WebSurfer|WebText|WebVoyager|Webzio|WeChat|Whisper',
    r'WordAI|Wordtune|WPBot|Writecream|WriterZen|Writescope|Writesonic|WRTNBot|xAI|Xanthorox|xBot|XLNet|YaK|YaML|YandexAdditional|YouBot|Zanista|Zendesk|Zero|Zhipu',
    r'Zhuque\ AI|Zimm',
)
# Motifs retirés : ils touchent des visiteurs ou des services utiles, pas des robots d'IA.
AI_BOTS_REMOVED = {
    'Quark': 'navigateur mobile Quark (visiteurs réels)',
    'WeChat': 'navigateur intégré de WeChat sur ordinateur',
    'FacebookExternalHit': 'aperçus de liens Facebook, Messenger et iMessage',
    'Applebot': 'moteur de recherche Apple ; l’IA Apple se refuse dans robots.txt (Applebot-Extended)',
    'Amazon': 'CloudFront et sondes Route 53 ; remplacé par Amazonbot',
    'Azure': 'sondes Azure Traffic Manager',
    'Hetzner': 'supervision d’hébergeur',
    'OVHcloud': 'supervision d’hébergeur',
    'Traefik': 'sondes de santé de proxy',
    'Klaviyo': 'flux produits et e-mails e-commerce',
}
AI_BOTS_ADDED = ('Amazonbot',)
# Recherche et assistants IA : robots documentés par leurs éditeurs comme non utilisés pour
# l'entraînement (index de recherche ou lecture à la demande d'un utilisateur). Exclus de
# ai_bots pour garder le site dans les réponses IA ; bloqués seulement par ai_search.
AI_SEARCH_BOTS = ('OAI-SearchBot', 'ChatGPT-User', 'Claude-SearchBot', 'Claude-User',
                  'PerplexityBot', 'Perplexity-User', 'MistralAI-Index', 'MistralAI-User',
                  'Amzn-SearchBot', 'Amzn-User', 'DuckAssistBot', 'Meta-ExternalFetcher')
# Firewall Rules by SmallGuard (Phenix Info). Les règles « décodées » lisent les paramètres
# comme PHP : unescape() d'Apache décode une fois les %xx ; « + » reste « + » (classe [\s+]).
# Les guillemets sont écrits \x22 et \x27 pour tenir dans RewriteCond expr "...".
SG_SCANNERS = ('nuclei', 'zgrab', 'ffuf', 'gobuster', 'dirbuster', 'feroxbuster', 'wfuzz', 'acunetix',
               'netsparker', 'invicti', 'whatweb', 'commix', 'xsstrike', 'dalfox', 'joomscan', 'droopescan',
               'cmsmap', 'jaeles', 'arachni', 'w3af', 'skipfish', 'wapiti', 'sqlninja', 'havij', r'\(hydra\)',
               r'fuzz\ faster\ u\ fool', r'\$\{jndi:',
               r'nmap\ scripting', r'interact\.sh',
               # Robots de reconnaissance relevés par SmallGuard Lite.
               'censysinspect', 'internetmeasurement', r'internet-measurement\.com', 'leakix', 'l9scan', 'criminalip',
               # Outils ajoutés d'après OWASP CRS 4.26 à 4.32 (règle 913100) et les relevés php2shell. Les scanners
               # qu'un client peut commander lui-même (Detectify, Qualys, SiteLock, Nessus) ne sont pas repris.
               'ghauri', 'whatwaf', 'wpprobe', 'sstimap', 'tplmap', 'lfimap', 'lfisuite', 'fimap', 'xsser', 'kadimus',
               'nettacker', 'dotdotpwn', 'jbrofuzz', 'ironwasp', 'jsql', 'graphw00f', r'graphql-cop', 'noseyparker',
               'trufflehog', 'libwhisker', 'jorgee', 'wprecon', r'\bbfac\b', 'l9explore', 'l9tcpid', 'yeswehack-hunter',
               'php2shell', 'b8rat/', r'mozilla/6\.0', r'^user-?agent$',
               'masscan', 'binaryedge', r'expanse,\ a\ palo\ alto', r'scaninfo@paloaltonetworks')
# Chemins exacts des sondes, jamais un simple mot : « /actuator/ » ou « /jenkins/ » peuvent être des pages.
SG_PLATFORM = (r'^/(actuator/(env|health|heapdump|gateway|mappings|beans|configprops|loggers)(/|$)|solr/admin(/|$)'
               r'|manager/html|jenkins/(script|login)|boaform/|GponForm/|\+CSCOE\+/|_ignition/execute-solution'
               r'|_profiler/phpinfo|app_dev\.php(/|$)|druid/index\.html|nacos/v1/)')
SG_WRAPPERS = r'((php|data|expect|phar|zip|glob|ssh2(\.[a-z]+)?|rar|ogg|compress\.(zlib|bzip2))://|data:[a-z0-9/+.%-]*;base64,)'
# Séparateurs SQL : espaces, « + », parenthèses et commentaires (/**/, --…, #…) employés par sqlmap.
SQL_SEP = r'(?:[\s+()]|/\*.*?\*/|--[^\n]*\n|\x23[^\n]*\n)'
SQLI_PATTERN = '(' + '|'.join([
    r'information_schema|sqlite_(version|master|schema)|mysql\.user|pg_catalog|sysobjects|syscolumns|@@version',
    r'\b(sleep|pg_sleep|benchmark|randomblob|extractvalue|updatexml|load_file|dbms_pipe\.receive_message)[\s+]*\(',
    r'waitfor' + SQL_SEP + r'+delay|into' + SQL_SEP + r'+(out|dump)file',
    r'\bunion' + SQL_SEP + r'+((all|distinct)' + SQL_SEP + r'+)?select\b',
    # Sous-requête et branchement : (select …), case when.
    r'\((?:[\s+]|/\*.*?\*/)*select\b|\bcase' + SQL_SEP + r'+when\b',
    # Comparaison booléenne : and 1=1, or 2>1, || 3 like 3 (aveugle booléen de sqlmap).
    r'(\b(and|or|xor|not)\b|&&|\|\|)' + SQL_SEP + r'*[\x22\x27]?[0-9]+[\x22\x27]?' + SQL_SEP
    + r'*(not' + SQL_SEP + r'+)?(=|<>|!=|<|>|\blike\b|\bbetween\b|\brlike\b|\bregexp\b)' + SQL_SEP + r'*[\x22\x27]?[0-9]+',
    # Tautologies sur chaînes : '1'='1, ' or true ; pas « "or rose" = cadeau ».
    r'[\x22\x27]' + SQL_SEP + r'*(or|and|xor)' + SQL_SEP + r'+([\x22\x27][a-z0-9_]*[\x22\x27]' + SQL_SEP
    + r'*=' + SQL_SEP + r'*[\x22\x27]|(true|false)\b)',
    # Fin de requête commentée après un guillemet, requêtes empilées, sondage ORDER BY, MySQL versionné.
    r'[\x22\x27][\s+)]*(--|/\*)',
    r';' + SQL_SEP + r'*(select|declare|exec|waitfor|shutdown)\b|;' + SQL_SEP + r'*(drop|truncate|alter)' + SQL_SEP + r'+(table|database)\b',
    r'\border' + SQL_SEP + r'+by' + SQL_SEP + r'+[0-9]+' + SQL_SEP + r'*(--|/\*|\x23)',
    r'/\*![0-9]*|\bconvert[\s+]*\([\s+]*int\b|\bcast[\s+]*\(.{0,80}\bas' + SQL_SEP + r'+(numeric|int|integer|char|varchar)\b',
]) + ')'
# Compléments V0.4.48, mesurés avec les essais officiels d'OWASP CRS 4.32 (PL1) rejoués en GET. Repris seulement ce qui
# vise un hébergement PHP sous Linux et ne touche ni une phrase ordinaire ni une URL publicitaire.
SQLI_MORE = '|' + '|'.join([
    r'\bselect\b[^&]{1,120}\bfrom' + SQL_SEP + r'+[`\x22]?(wp_|ps_|mysql\b|dual\b|pg_)',
    r'\bxp_cmdshell\b|\bprocedure' + SQL_SEP + r'+analyse\b|\bexecute' + SQL_SEP + r'+immediate\b',
    r'\b(find_in_set|group_concat|json_(keys|extract)|make_set|name_const|gtid_subset|st_[a-z]+geohash)\(',
    r'\bconcat(_ws)?\([\s+]*(0x|char\(|[\x22\x27]|@@|database\(|version\(|user\()|\b(database|current_user|session_user|system_user|version)\(\)',
    # Fonction après un guillemet (' or sqlite_x( ; « l'or massif (18 carats) » reste servi), comparaison de deux chaînes.
    r'[\x22\x27][\s+)]*(and|or|xor|\|\||&&)[\s+(!]*(not[\s+]+)?[a-z]+_[a-z_]*\(|[\x22\x27][\s+]*(!=|<>|<=>)[\s+]*[\x22\x27]',
    r'\bgroup' + SQL_SEP + r'+by\b[^&]{1,80}\bhaving\b',
    r';' + SQL_SEP + r'*(insert' + SQL_SEP + r'+into|delete' + SQL_SEP + r'+from|update' + SQL_SEP + r'+[^\s+]+' + SQL_SEP + r'+set)\b',
    r'[0-9]' + SQL_SEP + r'+(or|and)' + SQL_SEP + r'+(true|false)\b|\bhaving' + SQL_SEP + r'+[0-9]+' + SQL_SEP + r'*[=<>]|[0-9]\.e(\(|\.[a-z])',
    # Premier test d'un outil : identifiant numérique suivi d'un guillemet (?id=12').
    r'(^|&)(id|cat|page|page_id|p|post|pid|cid|uid|product_id|id_[a-z_]{1,30})=-?[0-9]+[\x22\x27\\]'])
XSS_MORE = '|' + '|'.join([
    r'&(tab|newline|colon|lpar);|&\x23x?0*(60|3c|58|3a);?|\+adw-|\xef\xbc\x9c[\s+]*/?script|-moz-binding|<[\s+]*(applet|marquee|animate|bgsound|v:)|<\?import\b',
    # JSFuck, accès aux objets du navigateur (avec commentaires ou crochets), pollution de prototype.
    r'!\[\][\s+]*[+)]|\[\]\[[\s+]*[(\[!]',
    r'\b(window|document|self|top|parent|globalthis)[\s+]*(/\*[^*]{0,60}\*/[\s+]*)*\)?[\s+]*(\[[\s+]*[\x22\x27/]|\.[\s+]*(/\*[^*]{0,60}\*/[\s+]*)*(cookie|location|domain|write(ln)?|body|queryselector|getelement[a-z]+|createelement|defaultview|eval|alert)\b)',
    r'\.(innerhtml|outerhtml|fromcharcode|constructor[\s+]*(\.|\[[\x22\x27]?)[\s+]*(constructor|prototype))\b|\bconstructor(\.|\[)prototype|__proto__',
    # « alerte(s) », « alert(s) » : pluriel, pas un appel.
    r'\b(alert|prompt|confirm|atob|btoa|settimeout|setinterval)\((?!(s|e|es)\))[^)&]{0,80}\)|[a-z]`[^`&]{0,80}\$\{',
    r'[\x22\x27][\s+]*(on(abort|after|animation|before|begin|blur|can|change|click|context|copy|cut|dbl|drag|drop|end|error|finish|focus|hash|input|invalid'
    r'|key|load|message|mouse|page|paste|pause|play|pointer|pop|ready|repeat|reset|resize|scroll|search|seek|select|start|submit|time|toggle|touch|transition|unload|volume|webkit|wheel|zoom)[a-z]{0,40}|formaction|srcdoc)[\s+]*='])
UNIX_COMMANDS = ('id|ls|cat|tac|nl|od|xxd|rev|head|tail|more|less|find|grep|egrep|awk|sed|cut|sort|cp|mv|rm|chmod|chown|touch|mkdir|ln|tar|gzip|gunzip|zcat'
                 '|unzip|base64|base32|echo|printf|curl|wget|fetch|lynx|nc|ncat|netcat|socat|telnet|ssh|scp|ftp|tftp|rsync|dig|host|nslookup|ping|busybox|env'
                 '|bash|sh|zsh|ksh|dash|php[0-9.]*|perl|python[0-9.]*|ruby|node|gcc|make|sudo|su|nohup|xargs|tee|crontab|kill|killall|mysql|mysqldump|column|flock|cd')
RCE_MORE = '|' + '|'.join([
    # Commande après un séparateur, suivie d'une option, d'un chemin, d'une variable ou d'une URL.
    r'([;|`\n&]|\$\()[\s+]*(' + UNIX_COMMANDS + r')[\s+]+(-{1,2}[a-z]|/|~|\.\.?/|\$|https?:|\*)',
    # Porte dérobée : ?x=ls -la, ?cmd=id.
    r'=[\s+]*(ls|cat|uname|wget|curl|rm|chmod|bash|sh|nc|busybox|python[0-9.]*|perl|base64|gunzip|zcat|mysqldump)[\s+]+(-{1,2}[a-z]|/[a-z])',
    r'(^|&)(cmd|exec|command|execute|shell|system)=(id|ls|dir|whoami|uname|pwd|env|phpinfo|ifconfig|cat)([&;|\s+]|$)',
    # Contournements : $IFS, substitution de processus, joker dans un chemin, guillemets vides, shellshock.
    r'\$\{?ifs\b|[<>]\((id|cat|ls|curl|wget|echo|bash|sh)\b|/\?{2,}/\?|/\[[a-z?*]\][a-z]{2}/|/etc/[a-z]*\[[a-z]\]|\(\)[\s+]*\{|\{(ls|cat|id|wget|curl|sh|bash),|\b(ba|z|k|da)?sh[\s+]+-c\b',
    r'[;|`][\s+]*[a-z]{0,8}(\x27\x27|\x22\x22|\\)[a-z]',
    r'(^|[=&;|`\s+\x22\x27(])/(usr/(local/)?)?s?bin/[a-z]|\|[\s+]*(base64|xxd|sh|bash|php|perl|python[0-9.]*)[\s+]*(-|\||&|$)',
    r'\bpowershell(\.exe)?[\s+]+-|\bcmd(\.exe)?[\s+]+/c\b|\bcertutil(\.exe)?[\s+]+-|\binvoke-(webrequest|expression|command)\b'])
PHP_MORE = '|' + '|'.join([
    r'\b(eval|exec|phpinfo|gzuncompress|gzdecode|bzdecompress|zlib_decode|hex2bin|convert_uudecode|get_defined_(vars|functions)|getallheaders|move_uploaded_file'
    r'|highlight_file|show_source|ini_set|posix_[a-z]+|p?fsockopen|unserialize|file_get_contents|readfile|array_(map|filter|walk)|func_get_args|putenv'
    r'|register_shutdown_function|curl_(exec|init)|mb_ereg_replace|reflectionfunction)\(',
    # Appel par chaîne : ("system")("id"), (system)('id'), $_[0](…) ; chr(115).chr(…).
    r'[\x22\x27](system|exec|passthru|shell_exec|popen|assert|eval|phpinfo)[\x22\x27][\s+)]*\(|\((system|exec|passthru|shell_exec|popen|assert|phpinfo)\)[\s+]*\(',
    r'\$[a-z0-9_]{1,20}(\[[^\]]{1,30}\]){1,3}[\s+]*\(|\bchr\([0-9]{1,3}\)[\s+]*[.,]|<\?[\s+(]'])
SECRET_FILES = r'(wp-config\.php|settings\.inc\.php|parameters\.(php|yml)|local\.xml|configuration\.php|\.env|\.ht(access|passwd)|\.my\.cnf|id_rsa|php\.ini)'
LFI_MORE = '|' + '|'.join([
    r'/etc/(gshadow|subuid|crontab|cron\.|sudoers|ssh/|apache2/|nginx/|mysql/|php/|fstab|resolv\.conf|hostname|os-release|environment|profile|exim4/|fail2ban/)',
    r'(^|[=/])/?proc/(version|mounts|cpuinfo|meminfo|net/|sched_debug|cmdline)|(^|=)/sys/(class|block|kernel|devices|fs)|/var/log/|/var/lib/(mysql|php)/|/root/\.|/usr/local/hestia/',
    r'(^|&)[a-z_]*(file|path|page|include|inc|template|tpl|doc|document|download|dl|load|read|view|folder|dir|src|img|image|url)=[^&]{0,300}' + SECRET_FILES + r'([&\x00]|$)',
    r'\b(boot|win)\.ini\b|\\system32\\'])
# Domaines de retour des outils de test (Nuclei, Burp, interactsh) : aucun usage par un visiteur.
OAST_HOSTS = r'\.(oast\.(fun|live|site|online|pro|me)|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io|requestrepo\.com)\b'
SSRF_MORE = '|' + '|'.join([
    r'(^|[=@.]|/)((host|gateway|kubernetes)\.docker\.internal|host\.containers\.internal|localtest\.me|lvh\.me)\b|\.svc\.cluster\.local\b|\.(nip|sslip)\.io\b|(^|=|/)ip6-loopback\b',
    r'metadata\.packet\.net|192\.0\.0\.192|fd00:ec2::254|\b(ldaps|netdoc|smb)://|\bjar:https?:',
    # Inclusion distante : script appelé par adresse IP.
    r'=(https?|ftp)://[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]+)?/[^&]{0,200}\.(php[0-9]?|txt|sh|pl|py|cgi)\b', OAST_HOSTS])
CRLF_MORE = r'|(^|[=\r\n])(get|post|head|put|delete)[\s+]+(/|https?://)[^\s+]{0,300}[\s+]+http/[0-9]'
# En-têtes lus par les extensions de statistiques et les journaux (User-Agent, Referer, Cookie) : preuves nettes seulement.
SG_HEADERS = '(' + '|'.join([
    r'\$\{[^}]{0,80}(jndi|lower:|upper:|::-|env:|sys:)|\(\)[\s]*\{[\s]*[:_;]|<[\s]*/?script\b|<\?php\b|<svg[^>]{0,60}onload|\bon(error|load)[\s]*=[\s]*[\x22\x27]?alert',
    r'\b[OC]:\+?[0-9]+:\x22[a-z0-9_\\]+\x22:[0-9]+:\{',
    r'\bunion[\s+]+((all|distinct)[\s+]+)?select[\s+]|\b(sleep|pg_sleep|benchmark)[\s]*\([\s]*[0-9]|\bextractvalue\(|\bupdatexml\(|\bwaitfor[\s+]+delay\b|information_schema',
    r'[;|`&][\s]*(wget|curl)[\s]+(-|https?:)|\$\((id|whoami|curl|wget|nslookup)\b|/etc/passwd\b', OAST_HOSTS]) + ')'
# Portes dérobées PHP connues : cherchées par les robots, présentes sur aucun site sain.
SG_WEBSHELLS = (r'(^|/)(alfa|alfanew|alfashell|wso[0-9.]*|wso-?shell|foxwso[a-z0-9]*|c99|c99shell|c100|r57|r57shell|r00t|b374k|indoxploit|gel4y|marijuana|priv8'
                r'|0byte|0x[a-z]?shell|web-?shell|sh3ll|shell[0-9]{0,3}|mini-?shell|bypass-?shell|simple-backdoor|php-backdoor|weevely|antichat|xleet(-shell)?'
                r'|leaf-?mailer[0-9.]*|lufix[0-9]*|wp_filemanager|wp-l0gin|wp-conflg)\.(php[0-9]?|phtml|phar)(/|$)')
# Dossier piège : n'existe sur aucun site, annoncé comme interdit dans robots.txt. Seul un robot indélicat y va.
SG_TRAP_PATH = 'admin-backup'
SG_INJECTIONS = (
    ('SG-SQLI', SQLI_PATTERN[:-1] + SQLI_MORE + ')'),
    ('SG-XSS', r'(<[^>]*(?:[\s/+]|%2f)on[a-z]{3,}[\s+]*=|<[\s+]*/?[\s+]*(script|iframe|object|embed|svg|math|base|meta|link|style|form|frameset)\b'
               # Sortie d'attribut sans « < » (" onfocus=alert(1)) : gestionnaire suivi d'un appel de fonction.
               r'|(?:["\'\s+]|%2f)on[a-z]{3,}[\s+]*=[\s+]*["\'`]?[\s+]*([a-z_$][\w$.\[\]\'"`+]*[\s+]*)?[(`]'
               # Sortie de chaîne JavaScript ('-alert(1)-', ";prompt`1`) : guillemet, opérateur, fonction de preuve.
               r'|[\x22\x27`][\s+]*[-+*/^|&;,][\s+]*(alert|prompt|confirm|eval|print|fetch|atob|settimeout|setinterval)[\s+]*[(`]'
               # Double encodage (%253Cscript) : balise encore encodée après un décodage.
               r'|%3c[\s+]*/?[\s+]*(script|iframe|svg|img|body|object|embed)\b'
               r'|(javascript|vbscript|livescript)[\s+]*:|data:text/html|document\.(cookie|domain|write)|\bsrcdoc[\s+]*=|expression[\s+]*\(' + XSS_MORE + ')'),
    ('SG-RCE',
               # « split system (3 unités) » : espace admis seulement devant une chaîne ou une variable.
               r'(\b(passthru|shell_exec|proc_open|popen|pcntl_exec)[\s+]*\(|\bsystem(\(|[\s+]+\([\s+]*[\x22\x27$`])'
               r'|\$\([\s+]*(id|whoami|uname|cat|curl|wget|nc|bash|sh|python[0-9.]*|perl|php|ls|sleep|ping)\b'
               # Commande seule (id, ls…) : suivie d'un séparateur ; commande et argument (curl http…) : telle quelle.
               # V0.4.32 : « && curl http://… » et « ;+wget+http… » passaient (séparateur exigé après l'argument).
               r'|(&&|=&|[;|`\n])[\s+]*((id|whoami|uname|env|printenv|pwd|ls|hostname|ifconfig|netstat|ps|sleep[\s+]+[0-9.]+|ping[\s+]+-[a-z]+[\s+]+[0-9]+|timeout[\s+]+[0-9]+)([\s+;|`&]|$)'
               r'|cat[\s+]+/|wget[\s+]|curl[\s+]|nc[\s+]+-|bash[\s+]+-|sh[\s+]+-c|python[0-9.]*[\s+]+-c|perl[\s+]+-e|nslookup[\s+])'
               # « set » seulement après && ou en tête de valeur (=&set&) : « jeu ; set » reste servi.
               r'|(&&|=&)[\s+]*set([\s+;|`&]|$)'
               r'|/bin/(ba|z|da|k)?sh\b|/dev/(tcp|udp)/'
               # Reprise bornée de 8G-QS-039 (désactivée : « wget » apparaît dans ~1 jeton base64 sur 15 000).
               r'|(^|[=&;|\s])(wget|phpinfo)([\s+(&;]|$)|\b(sp_executesql|wp_insert_user|sux0r|phpshells|quickbrute|remoteview|udtudt|xertive)\b'
               r'|pass(=|%3d)shell' + RCE_MORE + ')'),
    ('SG-PHP', r'(<\?(php|=)|\b[OC]:\+?[0-9]+:\x22[a-z0-9_\\]+\x22:[0-9]+:\{|\b(assert|create_function|call_user_func(_array)?|preg_replace'
               r'|base64_decode|gzinflate|str_rot13|file_put_contents|include(_once)?|require(_once)?)[\s+]*\('
               r'|allow_url_include|auto_(prepend|append)_file|disable_functions|open_basedir|\$_(get|post|request|cookie|server|files|env)\[' + PHP_MORE + ')'),
    ('SG-LFI', r'(file:///|/etc/(passwd|shadow|group|hosts|issue)\b|/proc/(self|[0-9]+)/(environ|cmdline|fd|maps)|\.\.(/|\\)'
               r'|c:\\windows\\' + LFI_MORE + ')'),
    ('SG-SSTI', r'(\{\{[\s+]*[0-9]+[\s+]*\*[\s+]*[0-9]+[\s+]*\}\}|\$\{[\s+]*[0-9]+[\s+]*\*[\s+]*[0-9]+[\s+]*\}'
                r'|\{\{[^}]{0,500}(__class__|__globals__|_self\.env|config\.items)|\$\{[\s+]*(jndi|env|sys):'
                # ERB, ASP, JSP : <%= 7*7 %>, <%# … %>.
                r'|<%[=\x23-]?[\s+]*[^%<>]{0,200}%>'
                # V0.4.46, d'après CRS 934200 : appel ou calcul dans {{ }} et #{ }, Velocity, FreeMarker. Les macros
                # publicitaires ({{campaign.name}}) n'ont ni parenthèse ni opérateur : elles restent servies.
                r'|(\{\{|\x23\{)[^{}]{0,300}[(*][^{}]{0,300}\}|\x23(set|foreach|evaluate|parse)[\s+]*\([\s+]*[\x22\x27$]|<\x23assign\b'
                # Smarty (PrestaShop) : ressources string: et eval:, variable $smarty, balises d'exécution.
                r'|\b(string|eval):[^&{\x22]{0,40}\{|\{\$smarty\b|\{(php|eval|fetch|include_php|math)[\s+}])'),
    ('SG-SSRF', r'(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[::1?\]|(gopher|dict|ldap|tftp)://'
                r'|://([^/@]*@)?(localhost|127\.[0-9]+\.[0-9]+\.[0-9]+|0\.0\.0\.0|0x7f[0-9a-f]{6}|2130706433)(?![0-9a-z.-])' + SSRF_MORE + ')'),
    ('SG-CRLF', r'([\r\n][\s+]*(set-cookie|location|content-(type|length)|refresh|x-[a-z-]+)[\s+]*:' + CRLF_MORE + ')'),
)
# Injections glissées dans le chemin (URL simplifiées, PATH_INFO) : le chemin est déjà décodé par Apache.
# Lacune fermée aussi par OWASP CRS 4.30 (GHSA-575j-qr6p-9763). LFI, SSRF et CRLF : déjà traités par 8G et Apache.
# Motifs plus stricts que sur les paramètres : un titre dans une URL (« Sleep (Deluxe) », « Union select music »,
# « T-shirt (Select).jpg ») reste servi.
SG_PATH_PATTERN = '(' + '|'.join([
    # SQL : fonction avec argument numérique, UNION suivi de colonnes, condition après un guillemet, commentaire final.
    r'information_schema|\b(sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\([\s]*([0-9]|\x27|\x22|\(|0x)',
    r'\bunion' + SQL_SEP + r'+((all|distinct)' + SQL_SEP + r'+)?select' + SQL_SEP + r'+([0-9]+|null|\x27|@|[a-z_]+\()[\s]*(,|--|\x23|$|\bfrom\b)',
    r'[\x22\x27][\s)]*(and|or|xor|\|\||&&)[\s(]+[\x22\x27]?[a-z0-9_]+[\x22\x27]?[\s]*(=|<|>|\blike\b)|[\x22\x27][\s)]*(--|/\*)',
    r'\b(and|or)[\s]+[0-9]+=[0-9]+',
    # Commandes : substitution, commande isolée entre séparateurs, commande et argument.
    r'\$\([\s]*(id|whoami|uname|cat|curl|wget|bash|sh|php|perl|python[0-9.]*|ls|sleep)\b|[;|`](id|whoami|uname|ls|pwd|env)([;|`]|$)',
    r'[;|&`][\s]*(cat[\s]+/|ls[\s]+[-/]|(wget|curl)[\s]+(-|https?:)|(ba)?sh[\s]+-|nc[\s]+-|sleep[\s]+[0-9]+[\s]*([;|&`]|$))',
    # PHP : balise, objet sérialisé, fonction appelée sur une chaîne ou une variable.
    r'<\?(php|=)|\b[OC]:\+?[0-9]+:\x22[a-z0-9_\\]+\x22:[0-9]+:\{',
    r'\b(system|passthru|shell_exec|exec|popen|proc_open|assert|eval|base64_decode|file_put_contents|call_user_func)\([\s]*[\x22\x27$]',
    # Gabarits : calcul ou appel dans {{ }}, ${ } ou #{ }, variable Smarty.
    r'(\{\{|\$\{|\x23\{)[^{}]{0,300}[(*][^{}]{0,300}\}|\{\$smarty\b|\$\{jndi:',
]) + ')'
# Un chemin ordinaire n'a aucun de ces caractères : les expressions ne sont alors pas évaluées.
SG_PATH_CHARS = r'[ \x22\x27`(){}<>;|$&*]'
# Apache Decode : signatures 8G qui changeraient de sens sur des paramètres décodés
# (caractères <, >, `, longueur, tiret initial) ; elles restent appliquées au texte brut.
APACHE_DECODE_SKIP = {'8G-QS-001', '8G-QS-002', '8G-QS-007'}


def expr_regex(pattern):
    """Expression régulière utilisable dans RewriteCond expr "... =~ m#...#i"."""
    pattern = pattern.replace('\\"', r'\x22').replace("\\'", r'\x27').replace('"', r'\x22').replace("'", r'\x27')
    if '#' in pattern:
        raise ValueError('Motif incompatible avec Apache Decode.')
    return pattern


def slash_or_2f(pattern):
    """unescape() garde %2F encodé : hors classes de caractères, « / » vaut aussi %2f."""
    out, in_class, escaped = [], False, False
    for char in pattern:
        if escaped:
            out.append(char); escaped = False
        elif char == '\\':
            out.append(char); escaped = True
        elif char == '[':
            out.append(char); in_class = True
        elif char == ']':
            out.append(char); in_class = False
        elif char == '/' and not in_class:
            out.append('(?:/|%2f)')
        else:
            out.append(char)
    return ''.join(out)


def decoded_cond(pattern):
    return 'RewriteCond expr "unescape(%{QUERY_STRING}) =~ m#' + expr_regex(slash_or_2f(pattern)) + '#i"'


ALIASES = {
    'CORE': 'CORE', 'QUERY STRING': 'QS', 'REQUEST URI': 'URI',
    'USER AGENT': 'UA', 'REMOTE HOST': 'RH', 'HTTP REFERRER': 'REF',
    'REQUEST METHOD': 'METHOD', 'HTTP COOKIE': 'COOKIE',
}


# Vérifier ou recharger Apache et nginx prend plusieurs secondes sur un serveur de quelques centaines de domaines.
SERVICE_TOOLS = {'apache2ctl', 'nginx', 'systemctl'}


def run(args):
    timeout = 120 if Path(args[0]).name in SERVICE_TOOLS else 30
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def version_tuple(value):
    """« 0.4.48 » -> (0, 4, 48) ; None pour une version absente ou illisible."""
    return tuple(map(int, value.split('.'))) if re.fullmatch(r'0\.[0-9]+\.[0-9]+', value) else None


def root_required():
    if os.geteuid() != 0:
        raise RuntimeError('Commande réservée à root.')


HESTIA_WEB_DOMAINS = '/usr/local/hestia/bin/v-list-web-domains'


@lru_cache(maxsize=None)
def hestia_web_domains(user):
    """Domaines web d'un compte d'après HestiaCP ; un seul appel par compte et par exécution."""
    try:
        result = run([HESTIA_WEB_DOMAINS, user, 'json'])
    except OSError as exc:
        raise RuntimeError('HestiaCP introuvable.') from exc
    if result.returncode:
        raise RuntimeError('Impossible de lire les domaines HestiaCP.')
    try:
        domains = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError('Réponse HestiaCP invalide.') from exc
    if not isinstance(domains, dict):
        raise RuntimeError('Réponse HestiaCP invalide.')
    return domains


def assert_domain(user, domain):
    if not USER_RE.fullmatch(user) or not DOMAIN_RE.fullmatch(domain):
        raise ValueError('Utilisateur ou domaine invalide.')
    # Vérification auprès de HestiaCP, pas de domaine arbitraire fourni par HTTP.
    if domain not in hestia_web_domains(user):
        raise ValueError('Domaine absent des domaines HestiaCP de cet utilisateur.')
    folder = Path('/home') / user / 'conf/web' / domain
    if not folder.is_dir() or folder.is_symlink():
        raise RuntimeError('Répertoire de configuration absent ou lien symbolique.')
    # Interdit les répertoires symboliques sur toute la chaîne contrôlée.
    for part in [Path('/home') / user / 'conf', Path('/home') / user / 'conf/web', folder]:
        if part.is_symlink():
            raise RuntimeError('Répertoire HestiaCP non fiable.')
        st = part.stat()
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise RuntimeError('Permissions non sûres sur : ' + str(part))
    return folder


def validate_rules(content):
    if len(content.encode()) > 256_000 or len(content) < 1000:
        raise ValueError('Taille des règles 8G inattendue.')
    if not re.search(r'^#\s*8G FIREWALL v1\.5\b', content, re.M):
        raise ValueError('Source officielle 8G v1.5 attendue (en-tête manquant).')
    for section in ['QUERY STRING', 'REQUEST URI', 'USER AGENT']:
        if not re.search(r'^#\s*8G:\[' + section + r'\]', content, re.M):
            raise ValueError('Section 8G absente : ' + section)
    if 'RewriteCond' not in content or 'RewriteRule' not in content:
        raise ValueError('Aucune règle Apache détectée.')
    if '\x00' in content:
        raise ValueError('Caractères binaires inattendus.')


def load_rules():
    """Charge uniquement les règles 8G livrées avec le module et vérifie leur intégrité."""
    if RULES.is_symlink() or not RULES.is_file():
        raise RuntimeError('Fichier des règles 8G intégré absent.')
    data = RULES.read_bytes()
    if hashlib.sha256(data).hexdigest() != RULES_SHA256:
        raise RuntimeError('Intégrité des règles 8G invalide : installation à corriger.')
    raw = data.decode('ascii')
    validate_rules(raw)
    return raw


@contextmanager
def exclusive_lock():
    """Évite deux validations/rechargements Apache simultanés."""
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def atomic_write(path, content, mode=0o644):
    if path.is_symlink():
        raise RuntimeError('Refus de remplacer un lien symbolique : ' + str(path))
    fd, tmp = tempfile.mkstemp(prefix='.sg8g-', dir=str(path.parent), text=True)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def classify(group, pattern):
    """Nom français succinct par signature, déterminé uniquement à la génération."""
    p = pattern.lower()
    labels = {
        'QS': 'Paramètre URL suspect', 'URI': 'Chemin URL suspect',
        'UA': 'Agent utilisateur suspect', 'RH': 'Hôte distant suspect',
        'REF': 'Référent HTTP suspect',
        'METHOD': 'Méthode HTTP interdite',
    }
    if group in ('QS', 'URI', 'REF'):
        if any(x in p for x in ('order(', 'select', 'insert', 'sql', 'benchmark', 'union', 'delete')):
            return 'Injection SQL suspectée'
        if any(x in p for x in ('/etc/', 'passwd', 'shadow', 'config', 'php\\', 'wp-', 'traversal', '(/|%2f)', 'filemanager')):
            return 'Accès ou inclusion de fichier suspect'
        if any(x in p for x in ('script', 'iframe', 'onerror', 'onload', 'embed', 'javascript', 'object')):
            return 'Injection HTML ou XSS suspectée'
        if any(x in p for x in ('cmd', 'command', 'exec', 'eval', 'shell')):
            return 'Exécution de commande suspectée'
    return labels.get(group, 'Signature 8G')


def check_exceptions(exceptions, catalog_ids):
    """Exceptions exactes, jamais de regex arbitraire issue du panneau."""
    if not isinstance(exceptions, (list, tuple)) or len(exceptions) > MAX_EXCEPTIONS:
        raise ValueError('Nombre d’exceptions incorrect (maximum 24).')
    normalized = []
    for row in exceptions:
        if not isinstance(row, dict) or set(row) != {'rule', 'method', 'path'}:
            raise ValueError('Format d’exception incorrect.')
        rule, method, path = row['rule'], row['method'], row['path']
        if not all(isinstance(x, str) for x in (rule, method, path)):
            raise ValueError('Exception invalide.')
        if rule not in catalog_ids or method not in METHODS:
            raise ValueError('Règle ou méthode inconnue dans une exception.')
        # Uniquement des chemins absolus simples, sans query string, fragments, ni caractères de configuration Apache.
        if (len(path) < 2 or len(path) > 180 or not path.startswith('/')
                or not re.fullmatch(r'/[A-Za-z0-9_./~+\-]+', path)
                or path.startswith('//') or '/./' in path or '/../' in path
                or path.endswith('/..') or path.endswith('/.') or '%2f' in path.lower()
                or '%5c' in path.lower() or '%00' in path.lower()):
            raise ValueError('Chemin d’exception invalide ou trop large : ' + path[:40])
        item = {'rule':rule,'method':method,'path':path}
        if item not in normalized:
            normalized.append(item)
    return normalized


def exception_guard(rule_id, exceptions):
    """Pour chaque correspondance exacte, pose un drapeau Apache et ignore uniquement cette règle."""
    entries = [x for x in exceptions if x['rule'] == rule_id]
    if not entries:
        return [], []
    name = 'SG_EX_' + rule_id.replace('-', '_')
    prolog = []
    for entry in entries:
        prolog.append('RewriteCond %{REQUEST_URI} ^' + re.escape(entry['path']) + '$ [NC]')
        if entry['method'] != '*':
            prolog.append('RewriteCond %{REQUEST_METHOD} ^' + entry['method'] + '$ [NC]')
        prolog.append('RewriteRule ^ - [E=' + name + ':1]')
    return prolog, ['RewriteCond %{ENV:' + name + '} !^1$']


def compiled_rules(raw, excluded=(), skipped_rules=(), exceptions=(), decode=False):
    """Lit les 122 expressions officielles, sans compiler la signature cookie retirée."""
    matches = list(re.finditer(r'^#\s*8G:\[([A-Z ]+)\][^\n]*$', raw, re.M))
    if not matches:
        raise ValueError('Sections 8G introuvables.')
    catalogue = []
    blocks = []
    for i, match in enumerate(matches):
        name = match.group(1)
        if name not in ALIASES:
            raise ValueError('Section 8G inconnue : ' + name)
        if name == 'CORE':
            continue  # RewriteBase n’est pas valable en contexte VirtualHost.
        group = ALIASES[name]
        src = raw[match.end(): matches[i+1].start() if i+1 < len(matches) else len(raw)]
        conditions = [line.strip() for line in src.splitlines() if line.strip().startswith('RewriteCond ')]
        actions = [line.strip() for line in src.splitlines() if line.strip().startswith('RewriteRule ')]
        if len(actions) != 1 or actions[0] != 'RewriteRule .* - [F]' or not conditions:
            raise ValueError('Structure 8G non reconnue pour ' + name)
        pieces = ['# Groupe 8G ' + name, '<IfModule mod_rewrite.c>']
        active = []
        for index, raw_condition in enumerate(conditions, 1):
            if not re.search(r'\[NC(?:,OR)?\]$', raw_condition):
                raise ValueError('Condition 8G non reconnue : ' + name)
            ident = f'8G-{group}-{index:03d}'
            # Cette signature 8G est volontairement retirée : faux positifs de consentement.
            if ident == '8G-COOKIE-001':
                continue
            label = RULE_LABEL_OVERRIDES.get(ident, classify(group, raw_condition))
            catalogue.append({'id':ident, 'group':group, 'name':label,
                              'pattern':raw_condition})
            if ident not in skipped_rules and group not in excluded:
                active.append((ident, label, raw_condition))
        # Pre-filtre 8G : si aucune signature du groupe ne correspond, eviter
        # toutes les actions individuelles. Le catalogue original reste intact.
        if active:
            skip_count = sum(1 + sum(x['rule'] == ident for x in exceptions)
                             for ident, _, _ in active)
            pieces.append('# Pre-filtre : toutes les signatures de ce groupe sont absentes.')
            for _, _, original in active:
                cond = re.sub(r'\s+\[NC(?:,OR)?\]$', ' [NC]', original)
                # mod_rewrite traite !regex comme la negation de la signature.
                cond = cond.replace('} ', '} !', 1)
                pieces.append(cond)
            pieces.append('RewriteRule ^ - [S=' + str(skip_count) + ']')
        for ident, label, raw_condition in active:
            prolog, guards = exception_guard(ident, exceptions)
            condition = re.sub(r'\[NC,OR\]$', '[NC]', raw_condition)
            pieces.extend(['# ' + ident + ' : ' + label] + prolog + guards +
                          [condition, 'RewriteRule .* - [F,L,E=SG_RULE:' + ident + ']'])
        if decode and group == 'QS':
            pieces.extend(decoded_qs(active, exceptions))
        if group == 'QS' and active:
            # Sans paramètres (cas le plus fréquent), tout le groupe est sauté d'un seul test.
            jump = sum(line.startswith('RewriteRule ') for line in pieces)
            pieces[2:2] = ['# Paramètres absents : groupe sans objet.', 'RewriteCond %{QUERY_STRING} ^$',
                           'RewriteRule ^ - [S=' + str(jump) + ']']
        pieces.append('</IfModule>')
        if active and group not in excluded:
            blocks.append('\n'.join(pieces))
    return catalogue, blocks


def ai_bot_conditions():
    """Groupes de la liste IA en conditions [OR], hors motifs retirés (lignes courtes pour Apache)."""
    groups = [[t for t in group.split('|') if t not in AI_BOTS_REMOVED] for group in AI_BOTS_GROUPS]
    groups[-1].extend(AI_BOTS_ADDED)
    groups = [g for g in groups if g]
    return ['RewriteCond %{HTTP_USER_AGENT} (' + '|'.join(g) + ') [NC' + (',OR]' if i < len(groups) - 1 else ']')
            for i, g in enumerate(groups)]


def decoded_qs(active, exceptions):
    """Apache Decode : signatures 8G des paramètres rejouées après décodage (requêtes avec %xx)."""
    rules = []
    for ident, label, raw_condition in active:
        if ident in APACHE_DECODE_SKIP:
            continue
        pattern = re.match(r'RewriteCond %\{QUERY_STRING\} (.*) \[NC(?:,OR)?\]$', raw_condition).group(1)
        prolog, guards = exception_guard(ident, exceptions)
        rules.append(['# ' + ident + ' décodé'] + prolog + guards +
                     [decoded_cond(pattern), 'RewriteRule .* - [F,L,E=SG_RULE:' + ident + ']'])
    count = sum(line.startswith('RewriteRule ') for rule in rules for line in rule)
    if not count:
        return []
    # Seul pré-filtre retenu : sans %xx, le texte décodé est identique au texte brut. Une
    # expression unique fusionnant le groupe coûtait ~1 ms par requête encodée (mesuré,
    # PCRE perd ses optimisations de départ sur une alternance de motifs « .* »).
    return (['# Apache Decode : sans %xx, le texte décodé est identique au texte brut déjà contrôlé.',
             'RewriteCond %{QUERY_STRING} !%',
             'RewriteRule ^ - [S=' + str(count) + ']']
            + [line for rule in rules for line in rule])


def trap_rules(enabled, exceptions=()):
    """Pièges, placés avant 8G : sinon une signature 8G répond la première et la jail « piège » ne voit rien.

    Une requête lancée par la page d'un autre site (image cachée pour faire bannir un visiteur) n'est pas comptée ;
    un navigateur ne laisse pas une page modifier Sec-Fetch-Site. SG-PROBE refuse quand même ces portes dérobées.
    """
    out = []
    for option, ident, path in (('sg_core', 'SG-WEBSHELL', SG_WEBSHELLS), ('honeypot', 'SG-TRAP', '^/' + SG_TRAP_PATH + '(/|$)')):
        if option in enabled:
            prolog, guards = exception_guard(ident, exceptions)
            out += ['# ' + ident + ' : ' + RULE_NAMES[ident]] + prolog + guards + [
                'RewriteCond %{HTTP:Sec-Fetch-Site} !^cross-site$ [NC]', 'RewriteCond %{REQUEST_URI} ' + path + ' [NC]',
                'RewriteRule ^ - [F,L,E=SG_RULE:' + ident + ']']
    return '# Pièges SmallGuard\n' + '\n'.join(out) + '\n' if out else ''


def smallguard_rules(enabled, exceptions=()):
    """Firewall Rules by SmallGuard : sondes, wrappers PHP et injections sur paramètres décodés."""
    blocks = []
    def rule(ident, conditions):
        prolog, guards = exception_guard(ident, exceptions)
        return ['# ' + ident + ' : ' + RULE_NAMES[ident]] + prolog + guards + list(conditions) + [
            'RewriteRule ^ - [F,L,E=SG_RULE:' + ident + ']']
    if 'sg_core' in enabled:
        # Outil php2shell : séparateur multipart qui lui est propre (indice de sonde, pas un correctif : mettre PHP à jour).
        blocks.append(rule('SG-SCANNER', ['RewriteCond %{HTTP:Content-Type} boundary=[^a-z0-9]*p2shell [NC,OR]',
                                          'RewriteCond %{HTTP_USER_AGENT} (' + '|'.join(SG_SCANNERS) + ') [NC]']))
        blocks.append(rule('SG-WRAPPER', ['RewriteCond %{QUERY_STRING} ' + SG_WRAPPERS + ' [NC,OR]',
                                          decoded_cond(SG_WRAPPERS)]))
        # Sondes Java, routeurs, VPN et frontaux de développement : sans objet sur un hébergement PHP,
        # elles finissent sinon en 404 rendue par WordPress ou PrestaShop (PHP et base de données).
        blocks.append(rule('SG-PLATFORM', ['RewriteCond %{REQUEST_URI} ' + SG_PLATFORM + ' [NC]']))
    if 'sg_injections' in enabled:
        names = '%{HTTP_USER_AGENT} %{HTTP_REFERER} %{HTTP_COOKIE}'
        # Lus bruts puis décodés : un seul « %zz » rend unescape() vide.
        blocks.append(rule('SG-HEADERS', ['RewriteCond "' + names + '" "' + SG_HEADERS.replace('"', r'\x22') + '" [NC,OR]',
                                          'RewriteCond expr "unescape(\'' + names + '\') =~ m#' + expr_regex(SG_HEADERS) + '#i"']))
    decoded = []
    if 'sg_injections' in enabled or 'apache_decode' in enabled:
        # Un %xx invalide fait renvoyer une chaîne vide à unescape() : contournement refusé.
        decoded.append(rule('SG-ENCODING', [r'RewriteCond %{QUERY_STRING} (%(?![0-9a-f]{2})|%00) [NC]']))
    if 'sg_injections' in enabled:
        decoded += [rule(ident, [decoded_cond(pattern)]) for ident, pattern in SG_INJECTIONS]
    if decoded:
        count = sum(line.startswith('RewriteRule ') for rule_lines in decoded for line in rule_lines)
        blocks.append(['# Paramètres absents : rien à décoder.', 'RewriteCond %{QUERY_STRING} ^$',
                       'RewriteRule ^ - [S=' + str(count) + ']'] + [line for r in decoded for line in r])
    if 'sg_injections' in enabled:
        path = rule('SG-PATH', ['RewriteCond expr "%{REQUEST_URI} =~ m#' + expr_regex(SG_PATH_PATTERN) + '#i"'])
        count = sum(line.startswith('RewriteRule ') for line in path)
        blocks.append(['# Chemin sans caractère d’injection : rien à contrôler.', 'RewriteCond expr "%{REQUEST_URI} !~ m#' + SG_PATH_CHARS + '#"',
                       'RewriteRule ^ - [S=' + str(count) + ']'] + path)
    if not blocks:
        return ''
    return '# Firewall Rules by SmallGuard\n' + '\n'.join('\n'.join(b) for b in blocks) + '\n'


def extra_options(enabled, exceptions=(), hosts=(), db_aliases=()):
    blocks = []
    def rule(ident, condition, label, more=()):
        prolog, guards = exception_guard(ident, exceptions)
        lines = ['# ' + label] + prolog + guards + ['RewriteCond ' + condition]
        lines += list(more)
        lines.append('RewriteRule ^ - [F,L,E=SG_RULE:' + ident + ']')
        blocks.append('\n'.join(lines) + '\n')
    if 'indexes' in enabled:
        blocks.append('# Listing des répertoires interdit\nOptions -Indexes\n')
    # « always setifempty » ne voit pas les en-têtes envoyés par PHP (PHP-FPM, proxy) : Apache
    # ajoutait un doublon. resp() lit les deux tables de réponse ; un « Header always set » de
    # .htaccess, appliqué après, garde la main.
    def header(name, value):
        return ' Header always set ' + name + ' "' + value + '" "expr=-z resp(\'' + name + '\')"'
    headers = []
    if 'nosniff' in enabled:
        headers.append(header('X-Content-Type-Options', 'nosniff'))
    if 'referrer_policy' in enabled:
        headers.append(header('Referrer-Policy', 'strict-origin-when-cross-origin'))
    if 'xframe' in enabled:
        headers.append(header('X-Frame-Options', 'SAMEORIGIN'))
    if 'permissions_policy' in enabled:
        # Jamais « payment » (Stripe, Apple Pay) ; géolocalisation laissée au site lui-même.
        headers.append(header('Permissions-Policy', 'camera=(), microphone=(), usb=(), geolocation=(self), browsing-topics=()'))
    if 'static_cache' in enabled:
        # Réponses 200/304 d'un fichier statique uniquement ; un Cache-Control de l'application
        # ou de mod_expires (.htaccess) est conservé. Une 404 d'image n'est jamais mise en cache.
        headers.append(' Header set Cache-Control "public, max-age=' + str(STATIC_CACHE_MAX_AGE) + '" "expr=-z resp(\'Cache-Control\')'
                       ' && %{REQUEST_STATUS} =~ /^(200|304)$/ && %{REQUEST_URI} =~ m#\\.(' + STATIC_CACHE_EXT + ')$#i"')
    if 'hide_powered_by' in enabled:
        # Version PHP divulguée : retirée des réponses normales et des pages d'erreur.
        headers += [' Header unset X-Powered-By', ' Header always unset X-Powered-By']
    if headers:
        blocks.append('<IfModule mod_headers.c>\n' + '\n'.join(headers) + '\n</IfModule>\n')
    if 'data_leak' in enabled:
        # Requêtes ciblant des secrets : chemins précis, sans interdire les JSON/XML publics.
        rule('SG-LEAK', r'%{REQUEST_URI} (^|/)(\.(git|svn|hg|bzr|ssh|idea|vscode|aws|kube|azure|terraform|claude|cursor)(/|$)|\.(s3cfg|boto|git-credentials|gitconfig|my\.cnf|mylogin\.cnf|pg_service\.conf|msmtprc|ftpconfig|credentials|dockerenv|python_history|claude\.json|remote-sync\.json)$|(sftp|ftp-sync|secrets?)\.json$|[^/]+\.tfstate(\.backup)?$|(symfony|gemfile|cargo|poetry|bun|uv)\.lock$|\.docker/config\.json$|\.settings/rules\.json$|\.env(\.[^/]+)?$|\.ht(access|passwd)$|\.user\.ini$|wp-config\.php(\.(bak|old|save)|\.[0-9]+)?$|composer\.(json|lock)$|auth\.json$|appsettings\.json$|sftp-settings\.json$|credentials?([._-][a-z0-9_-]+)?\.json$|token\.json$|package(-lock)?\.json$|yarn\.lock$|pnpm-lock\.yaml$|phpunit\.xml(\.dist)?$|debug\.log$|error_log$|\.DS_Store$|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$|[^/]+\.(ppk|p12|pfx|kdbx)$|\.(bash|zsh|mysql|psql)_history$|\.(npmrc|pypirc|netrc|pgpass)$|Dockerfile$) [NC]', 'Fichiers de configuration et secrets')
        # Tout élément caché, sauf .well-known (certificats, applications) et « .net » dans un titre de page.
        rule('SG-HIDDEN', r'%{REQUEST_URI} (^|/)\.(?!well-known(/|$)|net\b)[^/] [NC]', 'Fichiers et dossiers cachés')
        # Listes OWASP CRS : configurations par environnement, restes d'outils de développement, autres plateformes.
        rule('SG-SOURCE', r'%{REQUEST_URI} (^|/)(config[._-](dev|prod|test|staging|local|sample|backup)\.(json|php|xml|toml|txt|ini|rb)$|config\.(sample|dist)\.inc\.php$|wp-config[._-][^/]*$|sites/default/(default\.)?settings(\.local)?\.php$|app/etc/(env\.php|local\.xml)$|(web|meta)-inf/|__pycache__/|nbproject/|npm-shrinkwrap\.json$|(gruntfile|gulpfile|webpack\.config)\.js$|bower\.json$|(phpcs|weblogic|coverage)\.xml$|(debian|my|mysql|mysqldump)\.cnf$|initial_root_password$|[^/]+\.sql\.(rar|7z|zip|tbz2?|txz|tgz|lz|z|zst|[0-9]{1,3})$) [NC]', 'Configurations et fichiers de développement')
        rule('SG-BACKUP', r'%{REQUEST_URI} (^|/)(backups?|dumps?|private|logs?)/[^?]+\.(sql(\.gz)?|sqlite[0-9]?|db|bak|old|orig|log|zip|tar(\.gz)?|tgz)$ [NC]', 'Archives et journaux en répertoires privés')
        # Sauvegardes de code/configurations : les ZIP/CSV/JSON ordinaires restent accessibles.
        rule('SG-FILE-BACKUP', r'%{REQUEST_URI} \.(php[0-9]?|phtml|phar|ini|ya?ml|conf|cnf|log)(\.(bak|old|orig|save|swp|tmp|bkp|backup)|~)$ [NC]', 'Sauvegarde de script ou configuration publique')
        rule('SG-DB-DUMP', r'%{REQUEST_URI} \.(sql(\.(gz|bz2|xz))?|sqlite3?|db3?)$ [NC]', 'Export SQL ou base de données accessible')
        # Gabarits et modèles de configuration, servis en texte brut par Apache.
        rule('SG-SOURCE', r'%{REQUEST_URI} \.(tpl|twig|latte|neon|dist)$ [NC]', 'Gabarits et fichiers source')
        # IOC de noms précis, sans bloquer un phpMyAdmin légitime au nom standard.
        rule('SG-PROBE', r'%{REQUEST_URI} (^|/)((phpmyadmin|phpminiadmin|adminer|pma)[0-9]{1,8}(/|$)|(eval-stdin|backdoor|wpsuspicious|txsam_xadoo)\.php$|phpminiadmin[^/]{0,50}\.php$)|' + SG_WEBSHELLS + ' [NC]', 'Scan d’outils administrateur ou de fichiers suspects')
    if 'trace' in enabled:
        rule('SG-TRACE', '%{REQUEST_METHOD} ^(TRACE|TRACK)$ [NC]', 'Méthodes TRACE / TRACK interdites')
    # robots.txt reste lisible (refus explicite) ; ACME aussi.
    ai_paths = r'RewriteCond %{REQUEST_URI} !^/(robots\.txt$|\.well-known/) [NC]'
    ai_search = '(' + '|'.join(AI_SEARCH_BOTS) + ')'
    if 'ai_bots' in enabled:
        prolog, guards = exception_guard('SG-AI-BOT', exceptions)
        blocks.append('\n'.join(['# Robots IA : ' + AI_BOTS_SOURCE + ' (motifs à faux positifs retirés)']
                                + prolog + guards + [ai_paths,
                                # Recherche et assistants IA : option ai_search séparée.
                                'RewriteCond %{HTTP_USER_AGENT} !' + ai_search + ' [NC]',
                                # La boucle interne WordPress (cron, santé du site) affiche l'URL du site.
                                r'RewriteCond %{HTTP_USER_AGENT} !^WordPress/ [NC]']
                                + ai_bot_conditions()
                                + ['RewriteRule ^ - [F,L,E=SG_RULE:SG-AI-BOT]']) + '\n')
    if 'ai_search' in enabled:
        prolog, guards = exception_guard('SG-AI-SEARCH', exceptions)
        blocks.append('\n'.join(['# Recherche et assistants IA (ChatGPT, Claude, Perplexity, Le Chat...)']
                                + prolog + guards + [ai_paths,
                                'RewriteCond %{HTTP_USER_AGENT} ' + ai_search + ' [NC]',
                                'RewriteRule ^ - [F,L,E=SG_RULE:SG-AI-SEARCH]']) + '\n')
    if 'host_strict' in enabled:
        if not hosts:
            raise ValueError('Liste d’hôtes absente : Host strict impossible.')
        host_expr = '(?:' + '|'.join(re.escape(h) for h in hosts) + ')(?::[0-9]{1,5})?'
        rule('SG-HOST', '%{HTTP_HOST} !^' + host_expr + '$ [NC]', 'Nom d’hôte hors domaines et alias Hestia')
    if 'block_pma' in enabled:
        # mod_rewrite (VirtualHost) passe avant mod_alias : l'Alias global HestiaCP n'est jamais atteint.
        # « phpmyadmin » reste toujours bloqué, même après un changement d'alias.
        aliases = sorted({'phpmyadmin'} | {a.lower() for a in db_aliases})
        if any(not DB_ALIAS_RE.fullmatch(a) for a in aliases):
            raise ValueError('Alias phpMyAdmin / phpPgAdmin invalide.')
        rule('SG-PMA', '%{REQUEST_URI} ^/+(' + '|'.join(re.escape(a) for a in aliases) + ')(/|$) [NC]',
             'phpMyAdmin / phpPgAdmin : ' + ', '.join('/' + a for a in aliases))
    if 'cms' in enabled:
        # Chemins propres à WordPress et PrestaShop : sans effet sur un site d'un autre type.
        # WordPress aussi installé en sous-dossier (/blog/, /wordpress/) : chemins non ancrés à la racine.
        rule('SG-WP-XMLRPC', r'%{REQUEST_URI} (^|/)xmlrpc\.php$ [NC]', 'XML-RPC désactivé')
        # Le filtre des articles dans wp-admin utilise lui aussi author=ID ; chiffres encodés (%30 à %39) inclus.
        rule('SG-WP-AUTHOR', r'%{REQUEST_URI} !/wp-admin(/|$) [NC]', 'Énumération via author',
             more=(r'RewriteCond %{QUERY_STRING} (^|&)author=([0-9]|%3[0-9])+(&|$) [NC]',))
        # Liste des comptes par l'API REST : refusée sans cookie de session WordPress. L'éditeur
        # (Gutenberg) l'appelle une fois connecté et reste servi.
        # Paramètre lu décodé (« %75sers ») ; cookie testé en dernier. Un cookie forgé passe : mettre WordPress à jour
        # reste indispensable.
        anonymous = 'RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]'
        rule('SG-WP-USERS', r'%{REQUEST_URI} /wp-json/+wp/v2/users(/|$) [NC,OR]', 'Énumération des comptes via REST',
             more=(decoded_cond(r'(^|&)rest_route=/+wp/v2/users(/|&|$)'), anonymous))
        # wp2shell (CVE-2026-63030, WordPress 6.9.0 à 7.0.1) : /batch/v1 sert à l'éditeur, donc à un utilisateur connecté.
        # WooCommerce emploie /wc/store/v1/batch pour le panier : route différente, non touchée.
        rule('SG-WP-BATCH', r'%{REQUEST_URI} /wp-json/+batch/v1(/|$) [NC,OR]', 'API REST par lots sans connexion',
             more=(decoded_cond(r'(^|&)rest_route=/+batch/v1(/|&|$)'), anonymous))
        # CVE-2026-119977 (WordPress 4.7 à 7.1.3) : installateur accessible pendant une mise à jour. WordPress lit ce
        # dossier sur le disque, jamais par HTTP.
        rule('SG-WP-UPGRADE', r'%{REQUEST_URI} /wp-content/upgrade(-temp-backup)?(/|$) [NC]', 'Dossier de mise à jour WordPress')
        # wp-rocket-config, languages et fonts : jamais de PHP appelé par HTTP ; wp-media-*.php : dépôts de l'attaque
        # WP Rocket (CVE-2026-125812).
        rule('SG-WP-UPLOAD', r'%{REQUEST_URI} /wp-content/((uploads|languages|fonts|wp-rocket-config)/.*|wp-media-[^/]+)\.(php[0-9]?|phtml|phar)([./;]|$) [NC]', 'Scripts exécutables dans uploads WordPress')
        rule('SG-WP-PRIVATE', r'%{REQUEST_URI} /wp-content/(updraft|ai1wm-backups|backup|backups|wflogs)(/|$) [NC]', 'Sauvegardes et journaux WordPress')
        # Installateur inutile une fois WordPress en place : réinstallation si wp-config.php disparaît.
        rule('SG-WP-INSTALL', r'%{REQUEST_URI} /wp-admin/(install|setup-config)\.php$ [NC]', 'Installateur WordPress')
        # Version exposée : readme.html à la racine et manifeste Windows Live Writer (abandonné).
        rule('SG-WP-INFO', r'%{REQUEST_URI} (^/readme\.html$|/wp-includes/wlwmanifest\.xml$) [NC]', 'Empreinte de version WordPress')
        rule('SG-PS-UPLOAD', r'%{REQUEST_URI} ^/(upload|download)/.*\.(php[0-9]?|phtml|phar)([./;]|$) [NC]', 'Scripts exécutables dans uploads PrestaShop')
        # src/ et install/ réduits aux sous-dossiers PrestaShop : une page « /install/ » ou un « /src/app.js »
        # d'un autre site restent servis.
        rule('SG-PS-PRIVATE', r'%{REQUEST_URI} ^/(var/(logs?|cache|sessions)(/|$)|app/config(/|$)|config/settings\.inc\.php$|vendor/(autoload\.php$|composer(/|$)|bin(/|$))|src/(Adapter|Core|PrestaShopBundle)(/|$)|install(-dev)?/(index(_cli)?\.php|sandbox|controllers|classes|models|data|theme)(/|$)) [NC]', 'Répertoires internes PrestaShop')
        # Profileur Symfony ouvert sans connexion en mode débogage (PrestaShop 9 avant 9.2.2, GHSA-cw6r-fp2q-93mx) :
        # /<admin>/_profiler, /<admin>/index.php/_wdt, /admin-api/_profiler.
        rule('SG-PS-DEBUG', r'%{REQUEST_URI} (^|/)_(profiler|wdt)(/|$) [NC]', 'Profileur et barre de débogage Symfony')
        # LiteSpeed Cache avant 1.6.2 (CVE-2026-129968) : blocs ESI, appelés seulement par un serveur LiteSpeed, jamais par
        # un visiteur ni sous Apache. Slider Revolution (CVE-2026-117360) : fichiers publics sans contrôle d'accès, absents
        # des versions corrigées.
        rule('SG-PS-MODULE', r'%{REQUEST_URI} (/module/litespeedcache/esi(/|$)|/modules/revsliderprestashop/(ajax|rs-plugin/css/captions)\.php(/|$)) [NC,OR]',
             'Modules PrestaShop : LiteSpeed Cache (ESI) et Slider Revolution',
             more=(decoded_cond(r'(^|&)(module=litespeedcache&(.*&)?controller=esi|controller=esi&(.*&)?module=litespeedcache)(&|$)'),))
    if 'empty_ua' in enabled:
        # Facultatif : certains webhooks et sondes de supervision n'envoient aucun User-Agent.
        rule('SG-EMPTY-UA', r'%{HTTP_USER_AGENT} ^-?$', 'User-Agent absent',
             more=(r'RewriteCond %{REQUEST_URI} !^/\.well-known/ [NC]',))
    if 'wp_internal_php' in enabled:
        # Protections documentées par WordPress, optionnelles : incompatibilité possible Multisite (ms-files.php).
        rule('SG-WP-ADMIN-INCLUDES', r'%{REQUEST_URI} ^/wp-admin/includes(/|$) [NC]', 'Accès direct aux includes administrateur')
        rule('SG-WP-CORE-PHP', r'%{REQUEST_URI} ^/wp-includes/[^/]+\.php$ [NC]', 'Accès direct aux PHP internes WordPress')
        rule('SG-WP-TINYMCE-PHP', r'%{REQUEST_URI} ^/wp-includes/js/tinymce/langs/[^/]+\.php$ [NC]', 'Accès PHP aux traductions TinyMCE')
        rule('SG-WP-THEME-COMPAT', r'%{REQUEST_URI} ^/wp-includes/theme-compat(/|$) [NC]', 'Accès direct aux gabarits internes WordPress')
    return '\n'.join(blocks)


def render(raw, enabled, excluded_groups=(), skipped_rules=(), exceptions=(), hosts=(), db_aliases=()):
    if any(k not in ALL_OPTIONS for k in enabled):
        raise ValueError('Option inconnue.')
    catalogue, _ = compiled_rules(raw)
    all_ids = {r['id'] for r in catalogue} | {k for k in RULE_NAMES if k.startswith('SG-')}
    # Anciennes métadonnées : ignorer l'exclusion d'une signature désormais absente.
    skipped_rules = [k for k in skipped_rules if k != '8G-COOKIE-001']
    if any(k not in {r['id'] for r in catalogue} for k in skipped_rules):
        raise ValueError('Signature désactivée inconnue.')
    excluded_groups = [k for k in excluded_groups if k != 'COOKIE']
    if any(k not in (set(ALIASES.values()) - {'CORE', 'COOKIE'}) for k in excluded_groups):
        raise ValueError('Groupe 8G inconnu.')
    exceptions = check_exceptions(exceptions, all_ids)
    data = base64.urlsafe_b64encode(json.dumps(exceptions, separators=(',',':')).encode()).decode()
    out = ['# SmallGuard 8G - Fichier généré, ne pas éditer',
           '# Source : https://perishablepress.com/8g-firewall/',
           '# SG8G_GENERATOR=' + GENERATOR_VERSION,
           '# SG8G_OPTIONS=' + ','.join(sorted(set(enabled))),
           '# SG8G_SKIP=' + ','.join(sorted(set(excluded_groups))),
           '# SG8G_SKIP_RULES=' + ','.join(sorted(set(skipped_rules))),
           '# SG8G_EXCEPTIONS=' + data,
           '# SG8G_DB_ALIASES=' + (db_alias_stamp(db_aliases) if 'block_pma' in enabled else ''),
           '# Filtrage Apache uniquement (pas de PHP)',
           'RewriteEngine On', 'ServerSignature Off',
           '# Journalisation : %a = IP du client après mod_remoteip, jamais un en-tête brut.',
           '# Les tests lancés depuis le VPS affichent sa propre IP source.',
           # Sans le répertoire des journaux (sauvegarde HestiaCP restaurée ailleurs, répertoire supprimé),
           # Apache refuserait de démarrer : la journalisation est alors ignorée, le filtrage reste actif.
           '<IfFile "' + str(LOG.parent) + '">',
           # Après le statut : texte qui a déclenché la règle (%0 de la dernière condition remplie)
           # et User-Agent, entre guillemets (Apache échappe " et \\). Ni requête complète, ni cookie.
           '    LogFormat "SG8G|%{%Y-%m-%dT%H:%M:%S%z}t|%v|%a|%<{SG_RULE}e|-|-|%<m|%U|%>s|\\"%<{SG_MATCH}e\\"|\\"%{User-Agent}i\\"" sg8g',
           '    CustomLog "' + str(LOG) + '" sg8g env=SG_RULE',
           '</IfFile>',
           '# Règles Perishable Press, ID par signature.',
           '# 8G FIREWALL', '# https://perishablepress.com/8g-firewall/',
           '# Original 8G v1.5 20250927 · SHA256: ' + RULES_SHA256]
    # Seule la requete initiale est filtree. .htaccess et ErrorDocument creent
    # des sous-requetes internes ; leur repassage casserait les exceptions.
    # [S=n] saute les RewriteRule de SmallGuard, sans interrompre les autres
    # inclusions Apache eventuellement presentes apres notre fichier.
    body = [trap_rules(enabled, exceptions)] + compiled_rules(raw, excluded_groups, skipped_rules, exceptions, 'apache_decode' in enabled)[1]
    body += ['# Renforcement SmallGuard', extra_options(enabled, exceptions, hosts, db_aliases),
             smallguard_rules(enabled, exceptions)]
    # Le comptage comprend les drapeaux d'exception (RewriteRule E=SG_EX_*).
    # Les RewriteCond, les commentaires et les blocs IfModule ne comptent pas.
    count = sum(line.lstrip().startswith('RewriteRule ') for block in body for line in block.splitlines())
    if count:
        out.extend(['# Eviter le second filtrage des redirections internes Apache.',
                    'RewriteCond %{ENV:REDIRECT_STATUS} .',
                    'RewriteRule ^ - [S=' + str(count) + ']'])
    out.extend(body)
    # Chaque blocage note le texte qui l'a déclenché (%0 : dernière condition remplie, vide
    # pour une condition négative). Le nombre de lignes, donc les sauts [S=n], est inchangé.
    text = re.sub(r'(\[F,L,E=SG_RULE:[A-Z0-9-]+)\]', r'\1,E=SG_MATCH:%0]', '\n'.join(out))
    return text + '\n'


# Catalogue : familles de règles affichées par le panneau (titre, source).
CATALOGUE_FAMILIES = {
    'SMALLGUARD': ('Firewall Rules by SmallGuard', 'Phenix Info'),
    'AI': ('Robots IA', 'Ultimate AI Block List v1.8 (Perishable Press, adaptée) et documentations des éditeurs'),
    'FILES': ('Fichiers et secrets', 'Phenix Info'),
    'CMS': ('WordPress et PrestaShop', 'Phenix Info, recommandations WordPress'),
    'SERVER': ('Serveur', 'Phenix Info'),
    'HEADERS': ('En-têtes et directives', 'Phenix Info'),
}


def rule_family(ident):
    if ident.startswith('SG-AI-'):
        return 'AI'
    if ident in ('SG-SCANNER', 'SG-PLATFORM', 'SG-EMPTY-UA', 'SG-WRAPPER', 'SG-ENCODING', 'SG-PATH', 'SG-HEADERS', 'SG-WEBSHELL', 'SG-TRAP') or ident in dict(SG_INJECTIONS):
        return 'SMALLGUARD'
    if ident.startswith(('SG-WP-', 'SG-PS-')):
        return 'CMS'
    if ident in ('SG-TRACE', 'SG-HOST', 'SG-PMA'):
        return 'SERVER'
    return 'FILES'


def rules_catalogue(raw):
    """Catalogue complet : 8G, puis règles SmallGuard extraites de la configuration réellement générée."""
    catalogue = [dict(r, family='8G', option='', source='8G v1.5 (Perishable Press)') for r in compiled_rules(raw)[0]]
    seen = {}
    for option in sorted(ALL_OPTIONS):
        text = (extra_options([option], hosts=('domaine.tld', 'alias.domaine.tld'), db_aliases=('alias-hestia',))
                + trap_rules([option]) + smallguard_rules([option]))
        pending = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith('RewriteCond '):
                pending.append(line)
            elif line.startswith('RewriteRule '):
                found = re.search(r'E=SG_RULE:([A-Z0-9-]+)\]', line)
                if found and found.group(1) not in seen:
                    seen[found.group(1)] = (option, '\n'.join(pending))
                pending = []
            elif line.startswith(('Header ', 'Options ')):
                key = 'HDR-' + option.upper().replace('_', '-')
                lines = seen.get(key, (option, ''))[1].split('\n') if key in seen else []
                if line not in lines:
                    seen[key] = (option, '\n'.join(lines + [line]))
    for key, (option, pattern) in seen.items():
        if key.startswith('HDR-'):
            found = re.match(r'Header (?:always )?(?:set|setifempty|unset) (\S+)', pattern)
            name = found.group(1) if found else 'Listing des répertoires'
            catalogue.append({'id': key, 'group': 'HEADERS', 'family': 'HEADERS', 'name': name,
                              'pattern': pattern, 'option': option, 'source': CATALOGUE_FAMILIES['HEADERS'][1]})
        else:
            if key == 'SG-ENCODING':
                option = 'sg_injections,apache_decode'
            family = rule_family(key)
            catalogue.append({'id': key, 'group': family, 'family': family, 'name': RULE_NAMES.get(key, key),
                              'pattern': pattern, 'option': option, 'source': CATALOGUE_FAMILIES[family][1]})
    # Apache Decode : pas de signature propre, il rejoue les signatures 8G des paramètres.
    replayed = sum(1 for r in catalogue if r['id'].startswith('8G-QS-') and r['id'] not in APACHE_DECODE_SKIP)
    catalogue.append({'id': 'APACHE-DECODE', 'group': 'SMALLGUARD', 'family': 'SMALLGUARD',
                      'name': 'Apache Decode : ' + str(replayed) + ' signatures 8G-QS rejouées sur les paramètres décodés',
                      'pattern': 'RewriteCond expr "unescape(%{QUERY_STRING}) =~ m#…#i" (hors '
                                 + ', '.join(sorted(APACHE_DECODE_SKIP)) + ')',
                      'option': 'apache_decode', 'source': 'Phenix Info'})
    return catalogue


def get_paths(folder):
    # Includes standards Hestia : http et https. Les deux fichiers portent des noms uniques.
    return [folder / 'apache2.conf_smallguard8g', folder / 'apache2.ssl.conf_smallguard8g']


def nginx_paths(folder):
    # Includes nginx des modèles proxy HestiaCP (fin du bloc server) : http et https.
    return [folder / 'nginx.conf_smallguard8g', folder / 'nginx.ssl.conf_smallguard8g']


def nginx_db_tools_served(tools=None):
    """phpMyAdmin ou phpPgAdmin servi par nginx (HestiaCP 1.10.11 et plus, nginx en proxy) ?"""
    return any(path.is_file() for path in (NGINX_DB_TOOLS if tools is None else tools).values())


def render_nginx(db_aliases):
    """Refus nginx de phpMyAdmin / phpPgAdmin pour un domaine.

    « if » au niveau server : évalué avant le choix de la location, il couvre aussi
    /phpmyadmin/index.php, que la location imbriquée de HestiaCP prendrait sinon en charge.
    $uri est décodé et normalisé par nginx (//phpMyAdmin/ compris).
    Aucun error_page ici : le nginx.conf de HestiaCP le définit déjà au niveau http, et une seule
    directive error_page dans un bloc server annule toutes celles héritées (404, 410, 50x).
    """
    aliases = sorted({'phpmyadmin'} | {a.lower() for a in db_aliases})
    if any(not DB_ALIAS_RE.fullmatch(a) for a in aliases):
        raise ValueError('Alias phpMyAdmin / phpPgAdmin non pris en charge (caractères autorisés : a-z 0-9 . _ -).')
    pattern = '|'.join(a.replace('.', '\\.') for a in aliases)
    out = [NGINX_HEADER,
           '# SG8G_GENERATOR=' + GENERATOR_VERSION,
           '# phpMyAdmin et phpPgAdmin servis par nginx (HestiaCP 1.10.11 et plus) : refus avant Apache.',
           '# Ces refus ne figurent pas dans le journal SmallGuard (onglet Activité).']
    out += ['if ($uri ~* "^/+(' + pattern + ')(/|$)") {', '    return 403;', '}', '']
    return '\n'.join(out)


def install_logs():
    LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    if LOG.parent.is_symlink():
        raise RuntimeError('Répertoire de journaux symbolique interdit.')
    st = LOG.parent.stat()
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError('Permissions insuffisantes sur le répertoire des journaux.')
    if LOG.is_symlink():
        raise RuntimeError('Journal symbolique interdit.')
    if not LOG.exists():
        fd = os.open(LOG, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
        os.close(fd)
    rotate = Path('/etc/logrotate.d/smallguard8g')
    if not rotate.is_file():
        atomic_write(rotate, str(LOG) + ''' {
 daily
 rotate 30
 maxage 30
 missingok
 ifempty
 compress
 delaycompress
 create 0640 root adm
 sharedscripts
 postrotate
  /usr/sbin/apachectl graceful >/dev/null 2>&1 || true
 endscript
}
''')


def apply(user, domain, enabled, disable, excluded_groups=(), skipped_rules=(), exceptions=()):
    with exclusive_lock():
        return _apply_locked(user, domain, enabled, disable, excluded_groups, skipped_rules, exceptions)


def _apply_locked(user, domain, enabled, disable, excluded_groups=(), skipped_rules=(), exceptions=()):
    commit(prepare(user, domain, enabled, disable, excluded_groups, skipped_rules, exceptions))
    hestia_log(user, ('SmallGuard 8G désactivé' if disable else 'SmallGuard 8G appliqué') + ' : ' + domain)
    print(('Désactivé' if disable else 'Activé') + ' : ' + domain + ' (' + user + ')')


def managed_paths(paths, header, label):
    """Refuse un lien symbolique ou un fichier que SmallGuard n'a pas écrit."""
    for path in paths:
        if path.is_symlink():
            raise RuntimeError('Configuration ' + label + 'symbolique interdite.')
        if path.exists() and not path.read_text(encoding='utf-8').startswith(header):
            raise RuntimeError('Fichier de configuration ' + label + 'existant non géré : ' + str(path))
    return paths


def prepare(user, domain, enabled, disable, excluded_groups=(), skipped_rules=(), exceptions=()):
    """Contrôle un domaine et rend {fichier: contenu, ou None pour le supprimer} ; n'écrit rien."""
    root_required()
    folder = assert_domain(user, domain)
    paths = managed_paths(get_paths(folder), '# SmallGuard 8G - Fichier généré', '')
    # Une inclusion Hestia doit être réellement présente dans le VirtualHost HTTP.
    vhost = folder / 'apache2.conf'
    if not vhost.is_file() or vhost.is_symlink():
        raise RuntimeError('Configuration HTTP Apache du domaine introuvable.')
    if 'apache2.conf_*' not in vhost.read_text(encoding='utf-8'):
        raise RuntimeError('Le VirtualHost Apache ne charge pas les extensions apache2.conf_* : template incompatible.')
    # Une configuration HTTPS présente doit charger elle aussi notre inclusion.
    ssl_vhost = folder / 'apache2.ssl.conf'
    if ssl_vhost.is_symlink():
        raise RuntimeError('Configuration SSL symbolique interdite.')
    if ssl_vhost.is_file() and 'apache2.ssl.conf_*' not in ssl_vhost.read_text(encoding='utf-8'):
        raise RuntimeError('Le VirtualHost SSL ne charge pas apache2.ssl.conf_* : protection HTTPS impossible.')
    npaths = managed_paths(nginx_paths(folder), NGINX_HEADER, 'nginx ')
    changes = dict.fromkeys(paths + npaths)
    if disable:
        return changes
    # phpMyAdmin servi par nginx : le refus doit aussi être écrit côté nginx.
    want_nginx = 'block_pma' in enabled and nginx_db_tools_served()
    if want_nginx:
        for name, pattern in (('nginx.conf', 'nginx.conf_*'), ('nginx.ssl.conf', 'nginx.ssl.conf_*')):
            vhost_nginx = folder / name
            if vhost_nginx.is_symlink():
                raise RuntimeError('Configuration nginx symbolique interdite.')
            text = vhost_nginx.read_text(encoding='utf-8') if vhost_nginx.is_file() else ''
            if ('phpmyadmin.inc' in text or 'phppgadmin.inc' in text) and pattern not in text:
                raise RuntimeError('Le modèle nginx du domaine sert phpMyAdmin mais ne charge pas ' + pattern
                                   + ' : blocage impossible (ajoutez l’include au modèle ou décochez l’option).')
        want_nginx = (folder / 'nginx.conf').is_file()
    hosts = hestia_hosts(user, domain) if 'host_strict' in enabled else ()
    db_aliases = hestia_db_aliases() if 'block_pma' in enabled else ()
    changes.update(dict.fromkeys(paths, render(load_rules(), enabled, excluded_groups, skipped_rules, exceptions,
                                               hosts, db_aliases)))
    if want_nginx:
        changes.update(dict.fromkeys(npaths, render_nginx(db_aliases)))
    return changes


def commit(changes):
    """Écrit les fichiers, valide puis recharge une seule fois ; tout est remis en état au premier refus."""
    backup = {path: path.read_bytes() if path.exists() else None for path in changes}
    if any(content is not None for content in changes.values()):
        install_logs()
    nginx_changed = any(path.name.startswith('nginx.') and backup[path] != (None if content is None else content.encode('utf-8'))
                        for path, content in changes.items())
    services = [('Apache', '/usr/sbin/apache2ctl', 'configtest', 'apache2')]
    if nginx_changed:
        services.append(('nginx', '/usr/sbin/nginx', '-t', 'nginx'))
    try:
        for path, content in changes.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, content)
        for label, binary, check, _ in services:
            result = run([binary, check])
            if result.returncode:
                raise RuntimeError('Validation ' + label + ' échouée : ' + result.stderr.strip()[:500])
        for label, _, _, unit in services:
            result = run(['/usr/bin/systemctl', 'reload', unit])
            if result.returncode:
                raise RuntimeError('Rechargement ' + label + ' échoué : ' + result.stderr.strip()[:500])
    except Exception:
        for path, original in backup.items():
            if original is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, original.decode('utf-8'))
        # Un service qui ne répond plus ne doit pas masquer l'erreur d'origine : les fichiers sont déjà rétablis.
        for _, binary, check, unit in services:
            with suppress(OSError, subprocess.TimeoutExpired):
                run([binary, check])
                run(['/usr/bin/systemctl', 'reload', unit])
        raise


# Options et signatures dont la valeur par défaut a changé en dernier en 0.4.32 : avant, le panneau pré-coche les
# nouveautés et l'administrateur choisit ; une régénération en lot ne le fait pas à sa place.
REAPPLY_MIN_VERSION = (0, 4, 32)


def reapply(everything=False, list_only=False):
    """Régénère les domaines protégés, réglages conservés, avec un seul rechargement d'Apache.

    Si le lot est refusé, chaque domaine est repris seul : un domaine en défaut ne bloque pas les autres.
    Rend {'done': [...], 'failed': [{'domain', 'error'}], 'review': [{'domain', 'reason'}]}.
    """
    root_required()
    report = {'done': [], 'failed': [], 'review': []}
    with exclusive_lock():
        ready = []
        for item in domain_list():
            label = item['user'] + '/' + item['domain']
            if item['half_config']:
                report['review'].append({'domain': label, 'reason': 'configurations HTTP et HTTPS différentes'})
            elif not item['active'] or not (everything or item['needs_reapply']):
                continue
            elif (version_tuple(item['generator_version']) or (0,)) < REAPPLY_MIN_VERSION:
                report['review'].append({'domain': label, 'reason': 'version antérieure à 0.4.32'})
            elif list_only:
                report['done'].append(label)
            else:
                try:
                    ready.append((item, label, prepare(item['user'], item['domain'], item['options'], False, item['skip'],
                                                       item['skip_rules'], item['exceptions'])))
                except (ValueError, RuntimeError, OSError) as exc:
                    report['failed'].append({'domain': label, 'error': str(exc)})
        batches = [ready] if ready else []
        while batches:
            batch = batches.pop(0)
            try:
                commit({path: content for _, _, changes in batch for path, content in changes.items()})
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                if len(batch) > 1:
                    batches = [[entry] for entry in batch]
                else:
                    report['failed'].append({'domain': batch[0][1], 'error': str(exc)})
                continue
            for item, label, _ in batch:
                report['done'].append(label)
                hestia_log(item['user'], 'SmallGuard 8G régénéré : ' + item['domain'])
    return report


def print_reapply(report, list_only):
    """Compte rendu lisible de « reapply » ; rend le code de sortie."""
    for label in report['done']:
        print(('       ' if list_only else 'OK     ') + ' ' + label)
    for item in report['review']:
        print('À VOIR  ' + item['domain'] + ' : ' + item['reason'] + ', à enregistrer depuis le panneau')
    for item in report['failed']:
        print('ÉCHEC   ' + item['domain'] + ' : ' + item['error'].replace('\n', ' ')[:300])
    print('{} domaine(s) {}, {} échec(s), {} à voir'.format(
        len(report['done']), 'à régénérer' if list_only else 'régénéré(s)', len(report['failed']), len(report['review'])))
    return 1 if report['failed'] or report['review'] else 0


def hestia_log(user, message):
    """Trace l'action dans le journal HestiaCP (catégorie Web) ; un échec n'annule rien."""
    tool = Path('/usr/local/hestia/bin/v-log-action')
    if tool.is_file():
        with suppress(OSError, subprocess.TimeoutExpired):
            run([str(tool), user, 'Info', 'Web', message])


def iter_recent_lines(path, max_lines=50_000):
    """Lit les dernières lignes sans charger tout le journal actif.

    - Fichier ordinaire : parcours inversé par blocs de 64 Kio.
    - Archive gzip : lecture séquentielle et conservation bornée des dernières lignes.
    Les rotations restent consultables et l'ancien format de journal est préservé.
    """
    if path.suffix == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8', errors='replace') as stream:
            yield from reversed(deque(stream, maxlen=max_lines))
        return

    with path.open('rb') as stream:
        stream.seek(0, os.SEEK_END)
        remaining = stream.tell()
        pending = b''
        count = 0
        while remaining > 0 and count < max_lines:
            size = min(65_536, remaining)
            remaining -= size
            stream.seek(remaining)
            pending = stream.read(size) + pending
            pieces = pending.split(b'\n')
            pending = pieces[0]
            for line in reversed(pieces[1:]):
                if line:
                    yield line.decode('utf-8', errors='replace')
                    count += 1
                    if count >= max_lines:
                        return
        if pending and count < max_lines:
            yield pending.decode('utf-8', errors='replace')


def decode_log_line(line):
    """Lit les journaux historiques et le format original-first de V0.4.9.

    Les anciens journaux utilisaient REDIRECT_SG_RULE apres ErrorDocument.
    Les nouveaux mettent la signature initiale en premiere position ;
    les deux colonnes historiques restent presentes pour compatibilite.
    """
    source = line.rstrip('\r\n')
    if not source.startswith('SG8G|'):
        return None
    # V0.4.27 : « |"texte détecté"|"User-Agent" » en fin de ligne, guillemets échappés par Apache.
    detail = LOG_DETAIL_RE.search(source) if source.endswith('"') else None
    match = agent = None
    if detail:
        source = source[:detail.start()]
        match, agent = (apache_unescape(detail.group(1)), apache_unescape(detail.group(2)))
    # Nouveau format : règle courante et deux niveaux de redirection interne.
    # Le split borné conserve les caractères "|" éventuellement présents dans l'URL.
    modern = source.split('|', 8)
    if len(modern) == 9 and LOG_METHOD_RE.fullmatch(modern[7]):
        prefix, date, domain, ip, direct, redirect, redirect2, method, tail = modern
        candidates = (direct, redirect, redirect2)
    else:
        legacy = source.split('|', 6)
        if len(legacy) != 7:
            return None
        prefix, date, domain, ip, direct, method, tail = legacy
        candidates = (direct,)
    if prefix != 'SG8G' or '|' not in tail:
        return None
    url, status = tail.rsplit('|', 1)
    if len(status) != 3 or status[0] not in '12345' or not status.isdigit():
        return None
    rule = next((value for value in candidates if LOG_RULE_RE.fullmatch(value)), '-')
    return [prefix, date, domain, ip, rule, method, url, status, match, agent]


# Boucle déroulée : même langage que (?:[^"\\]|\\.)*, sans retour arrière coûteux.
LOG_DETAIL_RE = re.compile(r'\|"([^"\\]*(?:\\.[^"\\]*)*)"\|"([^"\\]*(?:\\.[^"\\]*)*)"$')
LOG_METHOD_RE = re.compile(r'[A-Z]{2,20}')
LOG_RULE_RE = re.compile(r'(?:8G|SG)-[A-Z0-9_-]{2,40}')
APACHE_ESCAPES = {'b': '\b', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', '"': '"', '\\': '\\'}


def apache_unescape(value):
    """Inverse de ap_escape_logitem ; « - » (variable absente) devient None."""
    if value == '-':
        return None
    if '\\' not in value:
        return value
    def back(found):
        code = found.group(1)
        if code.startswith('x') and len(code) == 3:
            return chr(int(code[1:], 16))
        return APACHE_ESCAPES.get(code, code)
    return re.sub(r'\\(x[0-9a-fA-F]{2}|.)', back, value)


def db_alias_stamp(aliases):
    """Empreinte stable des alias bloqués, inscrite dans l'en-tête du fichier généré."""
    return ','.join(sorted({'phpmyadmin'} | {a.lower() for a in aliases}))


def hestia_db_aliases(conf=None, tools=None, nginx_tools=None):
    """Alias phpMyAdmin et phpPgAdmin réellement servis par Apache ou par nginx.

    Sources réunies : DB_PMA_ALIAS / DB_PGA_ALIAS de hestia.conf, les directives Alias des
    fichiers Apache conf.d/*.inc et les « location /alias » des fichiers nginx conf.d/*.inc
    (HestiaCP 1.10.11 et plus). Un alias édité à la main reste couvert. phpPgAdmin n'est pris
    en compte que si l'un de ses fichiers existe.
    """
    conf = HESTIA_CONF if conf is None else conf
    tools = DB_TOOLS if tools is None else tools
    nginx_tools = NGINX_DB_TOOLS if nginx_tools is None else nginx_tools
    values = {}
    try:
        for line in conf.read_text(encoding='utf-8', errors='replace').splitlines():
            found = re.match(r"^\s*(DB_P[MG]A_ALIAS)=['\"]?([^'\"\s]*)['\"]?\s*$", line)
            if found:
                values[found.group(1)] = found.group(2)
    except OSError:
        pass
    found_in = {'phpmyadmin': 'défaut'}
    for default, (key, include) in tools.items():
        served = nginx_tools.get(default)
        if default != 'phpmyadmin' and not include.is_file() and not (served and served.is_file()):
            continue
        found_in.setdefault(default, 'défaut')
        if values.get(key):
            found_in.setdefault(values[key], str(conf) + ' (' + key + ')')
        for path, pattern in ((include, r'^\s*Alias\s+"?/([^\s"/]+)/?"?\s+"?/usr/share/'),
                              (served, r'^\s*location\s+(?:\^~\s+)?/([^\s/{~]+)/?\s*\{')):
            try:
                text = path.read_text(encoding='utf-8', errors='replace') if path and path.is_file() else ''
            except OSError:
                text = ''
            for found in re.finditer(pattern, text, re.M | re.I):
                # Modèle HestiaCP copié sans remplacement (« %pga_alias% », vu après la mise à jour 1.10.11) :
                # ce n'est pas un alias choisi, le nom par défaut déjà retenu couvre l'outil.
                if re.fullmatch(r'%[A-Za-z0-9_]+%', found.group(1)):
                    continue
                found_in.setdefault(found.group(1), str(path))
    aliases = {}
    for alias, source in found_in.items():
        aliases.setdefault(alias.lower(), source)
    for alias, source in aliases.items():
        if not DB_ALIAS_RE.fullmatch(alias):
            raise ValueError('Alias phpMyAdmin / phpPgAdmin « {} » non pris en charge, lu dans {} '
                             '(caractères autorisés : a-z 0-9 . _ -).'.format(alias[:40], source))
    return tuple(sorted(aliases))


_DB_STAMP_CACHE = []


def current_db_alias_stamp():
    """Empreinte des alias actuels, lue une fois par exécution ; None si illisible."""
    if not _DB_STAMP_CACHE:
        try:
            _DB_STAMP_CACHE.append(db_alias_stamp(hestia_db_aliases()))
        except (OSError, ValueError):
            _DB_STAMP_CACHE.append(None)
    return _DB_STAMP_CACHE[0]


def hestia_hosts(user, domain):
    """Construit la liste exacte des noms d’hôtes déclarés, sans faire confiance à une saisie Web."""
    sites = hestia_web_domains(user)
    if not isinstance(sites.get(domain), dict):
        raise RuntimeError('Domaine non présent dans HestiaCP.')
    aliases = sites[domain].get('ALIAS', sites[domain].get('ALIASES', ''))
    if not isinstance(aliases, str):
        raise RuntimeError('Alias HestiaCP au format inattendu.')
    hosts = [domain] + [x.lower() for x in re.split(r'[\s,]+', aliases.strip()) if x]
    if len(hosts) > 40 or any(not DOMAIN_RE.fullmatch(x) for x in hosts):
        raise ValueError('Alias invalide ou liste trop importante : mode Host strict refusé.')
    return tuple(sorted(set(hosts)))


def client_ip_diagnostic(modules, config_path=Path('/etc/apache2/mods-enabled/remoteip.conf')):
    """Diagnostique la chaîne IP Nginx -> Apache, sans modifier la configuration.

    %a est fiable pour le client public seulement si mod_remoteip traite
    un en-tête fourni par un reverse proxy explicitement autorisé.
    Ne jamais journaliser X-Real-IP / X-Forwarded-For directement : falsifiables.
    """
    present = 'remoteip_module' in modules
    header = ''
    has_trusted_proxy = False
    broad_trust = False
    if config_path.is_file():
        try:
            content = config_path.read_text(encoding='utf-8')
        except (OSError, UnicodeError):
            content = ''
        # Ignore les commentaires et ne considère que les directives actives.
        for line in content.splitlines():
            line = line.split('#', 1)[0].strip()
            match = re.match(r'^RemoteIPHeader\s+(\S+)\s*$', line, re.I)
            if match:
                header = match.group(1)
            trust = re.match(r'^RemoteIP(?:Internal|Trusted)Proxy(?:List)?\s+(\S+)', line, re.I)
            if trust:
                has_trusted_proxy = True
                if trust.group(1) in ('0.0.0.0/0', '::/0', '0/0'):
                    broad_trust = True
    if not present:
        status = 'attention'
        message = 'mod_remoteip absent : Apache peut journaliser l’IP du proxy Nginx.'
    elif not header:
        status = 'attention'
        message = 'En-tête RemoteIPHeader non trouvé dans la configuration standard HestiaCP.'
    elif not has_trusted_proxy:
        status = 'attention'
        message = 'Aucun proxy de confiance identifié : ne pas accepter les en-têtes IP sans restriction.'
    elif broad_trust:
        status = 'attention'
        message = 'Proxy de confiance trop large : risque d’usurpation d’adresse IP.'
    elif header.lower() != 'x-real-ip':
        status = 'verification'
        message = 'En-tête IP différent du réglage HestiaCP habituel : vérifier la chaîne de proxys.'
    else:
        status = 'configure'
        message = 'mod_remoteip et proxy de confiance détectés. Un test extérieur reste nécessaire.'
    return {'status': status, 'message': message, 'remoteip_loaded': present,
            'header': header, 'trusted_proxy_configured': has_trusted_proxy}


FAIL2BAN_FILTER = Path('/etc/fail2ban/filter.d/smallguard8g.conf')


def fail2ban_filter_state(path=None):
    """« absent », « ok » ou « outdated » : un filtre terminé par \\|403$ ne lit plus le journal V0.4.27."""
    path = FAIL2BAN_FILTER if path is None else path
    try:
        if path.is_symlink() or not path.is_file():
            return 'absent'
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return 'absent'
    lines = [l for l in text.splitlines() if l.lstrip().startswith('failregex') or l.startswith((' ', '\t'))]
    if any(re.search(r'\\\|403\$\s*$', l) for l in lines):
        return 'outdated'
    return 'ok'


def diagnose(user, domain):
    root_required()
    folder = assert_domain(user, domain)
    http = folder / 'apache2.conf'
    https = folder / 'apache2.ssl.conf'
    def included(file, pattern):
        return file.is_file() and not file.is_symlink() and pattern in file.read_text(encoding='utf-8')
    result = run(['/usr/sbin/apache2ctl', '-M'])
    return {'domain': domain, 'http_include': included(http, 'apache2.conf_*'),
            'https_present': https.exists(), 'https_include': included(https, 'apache2.ssl.conf_*'),
            'rewrite_available': 'rewrite_module' in result.stdout,
            'headers_available': 'headers_module' in result.stdout,
            'client_ip': client_ip_diagnostic(result.stdout)}


@lru_cache(maxsize=1)
def known_rule_ids():
    """Identifiants acceptés dans une exception ; calculés une fois par exécution."""
    return frozenset(r['id'] for r in compiled_rules(load_rules())[0]) | {k for k in RULE_NAMES if k.startswith('SG-')}


def config_meta(raw, key):
    """Valeur de l'en-tête « # SG8G_<key>= » d'un fichier généré, vide si absent."""
    found = re.search(r'^# SG8G_' + key + r'=([^\r\n]*)$', raw, re.M)
    return found.group(1) if found else ''


def config_info(folder):
    """Lit uniquement les options inscrites dans un fichier généré par SmallGuard."""
    paths = get_paths(folder)
    infos = []
    for path in paths:
        if not path.is_file() or path.is_symlink():
            continue
        try:
            raw = path.read_text(encoding='utf-8')
        except (OSError, UnicodeError):
            continue
        if not raw.startswith('# SmallGuard 8G - Fichier généré'):
            continue
        meta = partial(config_meta, raw)
        try:
            encoded = meta('EXCEPTIONS')
            exemptions = json.loads(base64.urlsafe_b64decode(encoded).decode()) if encoded else []
            if exemptions:
                # Ne pas perdre les autres exceptions à cause d'une ancienne règle retirée.
                exemptions = [ex for ex in exemptions if not (isinstance(ex, dict) and ex.get('rule') == '8G-COOKIE-001')]
                exemptions = check_exceptions(exemptions, known_rule_ids())
        except (ValueError, TypeError, UnicodeError, binascii.Error):
            exemptions = []
        generator = meta('GENERATOR')
        # Les fichiers antérieurs à 0.4.10 ne portaient aucun identifiant ; une version future n'est pas réécrite.
        installed = version_tuple(generator)
        needs_reapply = installed is None or installed < RULES_VERSION
        options = list(filter(None, meta('OPTIONS').split(',')))
        if LEGACY_CMS_OPTIONS & set(options):
            # Configuration à profils : ses options CMS deviennent l'option unique « cms ».
            options = [o for o in options if o not in LEGACY_CMS_OPTIONS] + ['cms']
        reason = 'version' if needs_reapply else ''
        if 'block_pma' in options and not needs_reapply:
            # Alias phpMyAdmin changé dans HestiaCP depuis l'enregistrement : la règle ne le couvre plus.
            current = current_db_alias_stamp()
            if current is not None and meta('DB_ALIASES') != current:
                needs_reapply, reason = True, 'db_alias'
        infos.append({'generator_version': generator, 'needs_reapply': needs_reapply, 'reapply_reason': reason,
                      'options': options,
                      'skip': [s for s in meta('SKIP').split(',') if s and s != 'COOKIE'],
                      'skip_rules': [s for s in meta('SKIP_RULES').split(',') if s and s != '8G-COOKIE-001'],
                      'exceptions': exemptions})
    nginx_files = [p for p in nginx_paths(folder) if p.is_file() and not p.is_symlink()]
    if not infos:
        # Refus nginx restant sans configuration Apache : à nettoyer (désactivation).
        return {'active': False, 'options': [], 'skip': [], 'skip_rules': [], 'exceptions': [],
                'half_config': bool(nginx_files), 'generator_version': '', 'needs_reapply': False, 'reapply_reason': ''}
    ok = len(infos) == 2 and infos[0] == infos[1]
    # Si HTTP et HTTPS diffèrent, une révision manuelle est nécessaire.
    needs_reapply = not ok or any(item['needs_reapply'] for item in infos)
    state = dict(infos[0])
    if (not needs_reapply and 'block_pma' in state.get('options', []) and not nginx_files
            and (folder / 'nginx.conf').is_file() and nginx_db_tools_served()):
        # HestiaCP 1.10.11 : phpMyAdmin passé à nginx, le refus nginx manque encore.
        needs_reapply, state['reapply_reason'] = True, 'nginx_pma'
    if not needs_reapply and any('\nerror_page ' in p.read_text(encoding='utf-8', errors='replace') for p in nginx_files):
        # V0.4.38 et V0.4.39 : error_page annulait les pages 404 et 50x de HestiaCP.
        needs_reapply, state['reapply_reason'] = True, 'nginx_error_page'
    state['needs_reapply'] = needs_reapply
    if needs_reapply and not state.get('reapply_reason'):
        state['reapply_reason'] = 'version'
    return dict(active=ok, half_config=not ok, **state)


def domain_list(only_user=None):
    """Inventorie les propriétaires et domaines exposés par la CLI officielle Hestia.

    only_user limite l'inventaire à un compte (raccourcis des pages Web de HestiaCP) :
    un seul appel v-list-web-domains au lieu d'un par compte.
    """
    root_required()
    if only_user is not None:
        if not USER_RE.fullmatch(only_user):
            raise ValueError('Utilisateur invalide.')
        users = {only_user: {}}
    else:
        inventory = hestia_inventory()
        if inventory is not None:
            return [dict(user=user, domain=domain, **config_info(Path('/home') / user / 'conf/web' / domain))
                    for user, domain in inventory
                    if (Path('/home') / user / 'conf/web' / domain).is_dir()
                    and not (Path('/home') / user / 'conf/web' / domain).is_symlink()]
        cmd = Path('/usr/local/hestia/bin/v-list-users')
        if not cmd.is_file():
            raise RuntimeError('Commande v-list-users manquante.')
        result = run([str(cmd), 'json'])
        if result.returncode:
            raise RuntimeError('Lecture des utilisateurs Hestia impossible.')
        users = json.loads(result.stdout)
        if not isinstance(users, dict):
            raise RuntimeError('Format Hestia v-list-users inattendu.')
    found = []
    for user in sorted(users):
        if not USER_RE.fullmatch(user):
            continue
        try:
            sites = hestia_web_domains(user)
        except RuntimeError:
            continue
        for domain in sorted(sites):
            if not DOMAIN_RE.fullmatch(domain):
                continue
            folder = Path('/home') / user / 'conf/web' / domain
            if folder.is_dir() and not folder.is_symlink():
                found.append(dict(user=user, domain=domain, **config_info(folder)))
    return found


HESTIA_INVENTORY = Path('/usr/local/hestia/bin/v-list-sys-inventory')


def hestia_inventory():
    """(utilisateur, domaine web) de tous les comptes en un appel (HestiaCP 1.10.11 et plus).

    None si la commande est absente ou sa réponse inattendue : inventaire classique alors.
    """
    if not HESTIA_INVENTORY.is_file():
        return None
    try:
        result = run([str(HESTIA_INVENTORY), 'json'])
        data = json.loads(result.stdout) if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    pairs = []
    for user in sorted(data):
        web = data[user].get('WEB') if isinstance(data[user], dict) else None
        if not USER_RE.fullmatch(user) or not isinstance(web, dict):
            continue
        pairs += [(user, domain) for domain in sorted(web) if DOMAIN_RE.fullmatch(domain)]
    return pairs


def validate_url_filter(url):
    """Recherche partielle sur le chemin uniquement, sans chaîne de requête ni regex."""
    if url is None or url == '':
        return None
    if not isinstance(url, str) or len(url) > 160 or not re.fullmatch(r'[A-Za-z0-9/_~.%+:-]+', url):
        raise ValueError('Filtre URL invalide (chemin sans paramètres, 160 caractères maximum).')
    return url


def rule_names():
    """Identifiant -> libellé, y compris les signatures retirées encore présentes dans les journaux."""
    names = {r['id']: r['name'] for r in compiled_rules(load_rules())[0]}
    names.update(RULE_NAMES)
    names.update(LEGACY_RULE_NAMES)
    return names


def log_files():
    """Journal actif puis rotations (gz compris, 30 jours max.), du plus récent au plus ancien."""
    if not LOG.exists():
        return []
    if LOG.is_symlink() or not LOG.is_file():
        raise RuntimeError('Journal non fiable.')
    paths=[LOG] + [LOG.with_name(LOG.name+'.'+str(n)) for n in range(1,31)]
    paths += [LOG.with_name(LOG.name+'.'+str(n)+'.gz') for n in range(1,31)]
    paths=[p for p in paths if p.exists()]
    paths.sort(key=lambda p: (p.stat().st_mtime_ns if not p.is_symlink() else 0), reverse=True)
    return paths


STATS_MAX_LINES = 50_000


def log_stats(hours=24, now=None, domain=None):
    """Synthèse en lecture seule pour le panneau : un seul passage sur les journaux récents.

    Les lignes sont lues du plus récent au plus ancien ; la lecture s'arrête
    dès qu'une ligne précède nettement la fenêtre demandée.
    """
    if not isinstance(hours, int) or hours < 1 or hours > 168:
        raise ValueError('Fenêtre de statistiques incorrecte (1 à 168 heures).')
    # Un domaine précis : même passage, lignes des autres domaines ignorées.
    if domain is not None and not DOMAIN_RE.fullmatch(domain):
        raise ValueError('Domaine incorrect.')
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    # Apache écrit à la fin de chaque requête : tolérance pour les lignes légèrement désordonnées.
    stop = start - timedelta(minutes=10)
    hourly = [0] * hours
    start_ts, stop_ts, now_ts = start.timestamp(), stop.timestamp(), now.timestamp()
    domains, rules, ips = Counter(), Counter(), Counter()
    # Détail des IP les plus actives : domaines touchés et signatures, borné en mémoire.
    ip_domains, ip_rules = {}, {}
    total = seen = 0
    names = rule_names()
    capped = False
    for file in log_files():
        if file.is_symlink() or not file.is_file():
            raise RuntimeError('Journal non fiable : ' + str(file))
        read = 0
        finished = False
        for line in iter_recent_lines(file, STATS_MAX_LINES):
            read += 1
            seen += 1
            if seen > 300000:
                finished = capped = True
                break
            row = decode_log_line(line)
            if row is None:
                continue
            stamp = row[1]
            # Apache écrit +0100 ; Python < 3.11 n'accepte que +01:00 dans fromisoformat,
            # nettement plus rapide que strptime sur de gros journaux.
            if len(stamp) == 24 and stamp[19] in '+-':
                stamp = stamp[:22] + ':' + stamp[22:]
            try:
                when = datetime.fromisoformat(stamp)
            except ValueError:
                continue
            if when.tzinfo is None:
                continue
            when = when.timestamp()
            if when < stop_ts:
                finished = True
                break
            if when < start_ts or when > now_ts:
                continue
            if domain is not None and row[2] != domain:
                continue
            total += 1
            ip = row[3]
            ips[ip] += 1
            if ip in ip_rules or len(ip_rules) < 50_000:
                ip_domains.setdefault(ip, set()).add(row[2])
                ip_rules.setdefault(ip, Counter())[row[4]] += 1
            domains[row[2]] += 1
            rules[row[4]] += 1
            hourly[min(hours - 1, int((when - start_ts) // 3600))] += 1
        if finished:
            break
        if read >= STATS_MAX_LINES:
            # Lecture bornée atteinte sans sortir de la fenêtre : total minimal.
            capped = True
            break
    top = [{'id': rule, 'name': names.get(rule, 'Règle non cataloguée'), 'count': count}
           for rule, count in rules.most_common(5)]
    top_ips = []
    for ip, count in ips.most_common(5):
        rule = ip_rules[ip].most_common(1)[0][0] if ip in ip_rules else ''
        top_ips.append({'ip': ip, 'count': count, 'domains': len(ip_domains.get(ip, ())),
                        'rule': rule, 'rule_name': names.get(rule, 'Règle non cataloguée') if rule else ''})
    return {'hours': hours, 'total': total, 'unique_ips': len(ips), 'unique_rules': len(rules), 'domains': dict(domains),
            'hourly': hourly, 'top': top, 'top_ips': top_ips, 'capped': capped, 'until': now.isoformat(timespec='seconds')}


def server_zone():
    """Fuseau du serveur pour datetime ; None = heure locale du processus."""
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(server_timezone())
    except (ImportError, ValueError, OSError, KeyError):  # décalage seul ou base de fuseaux absente
        return None


def server_stamp(stamp, zone):
    """Date du journal ramenée à l'heure du serveur : Apache peut écrire dans un autre fuseau (+0000)."""
    try:
        return datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%S%z').astimezone(zone).strftime('%Y-%m-%dT%H:%M:%S%z')
    except (ValueError, OverflowError):
        return stamp


def log_events(domain=None, rule=None, limit=100, since=None, until=None, ip=None, url=None):
    """Journal au format JSON limité, sans données POST ni cookies."""
    if domain and not DOMAIN_RE.fullmatch(domain):
        raise ValueError('Domaine incorrect.')
    if rule and not re.fullmatch(r'[A-Z0-9_-]{2,40}',rule):
        raise ValueError('Règle incorrecte.')
    if ip and not re.fullmatch(r'[0-9a-fA-F:.]{2,45}',ip):
        raise ValueError('Adresse IP incorrecte.')
    url = validate_url_filter(url)
    if limit<1 or limit>500:
        raise ValueError('Limite incorrecte.')
    for value in (since,until):
        if value and not re.fullmatch(r'20[0-9]{2}-[01][0-9]-[0-3][0-9]',value):
            raise ValueError('Date incorrecte.')
    paths = log_files()
    items=[]
    seen=0
    names = rule_names()
    zone = server_zone()
    for file in paths:
        if file.is_symlink() or not file.is_file():
            raise RuntimeError('Journal non fiable : '+str(file))
        # Le journal actif est parcouru à l'envers ; les .gz restent pris en charge.
        for ln in iter_recent_lines(file):
            seen+=1
            if seen>300000: return items
            row=decode_log_line(ln)
            if row is None:
                continue
            if domain and row[2]!=domain:
                continue
            if rule and row[4]!=rule:
                continue
            if ip and row[3]!=ip:
                continue
            if url and url.casefold() not in row[6].casefold():
                continue
            stamp = server_stamp(row[1], zone)
            if since and stamp[:10] < since:
                continue
            if until and stamp[:10] > until:
                continue
            items.append({'date':stamp,'domaine':row[2],'ip':row[3],
                          'regle':row[4],'nom':names.get(row[4], 'Identifiant absent (ancien journal)' if row[4] == '-' else 'Règle non cataloguée'),
                          'methode':row[5],'url':row[6][:512], 'statut':row[7],
                          # None : journal antérieur à V0.4.27 ; '' : règle négative (rien à citer).
                          'detecte':None if row[8] is None else row[8][:512],
                          'agent':None if row[9] is None else row[9][:512]})
            if len(items)>=limit:
                return items
    return items


def purge_logs():
    """Purge uniquement les journaux SmallGuard, sous verrou d'administration."""
    root_required()
    with exclusive_lock():
        if LOG.is_symlink():
            raise RuntimeError('Lien symbolique interdit.')
        if LOG.is_file():
            # La troncature garde le descripteur ouvert par Apache utilisable.
            with LOG.open('w', encoding='utf-8'):
                pass
        for older in LOG.parent.glob('blocked.log.*'):
            if not re.fullmatch(r'blocked\.log\.[0-9]+(?:\.gz)?', older.name):
                continue
            if older.is_symlink() or not older.is_file():
                raise RuntimeError('Rotation non fiable : ' + older.name)
            older.unlink()


# ---------------------------------------------------------------------------
# Bannissements : vue globale du pare-feu HestiaCP, des listes ipset et de Fail2ban.
# Lecture seule, sauf « unban » qui passe par Fail2ban puis par v-delete-firewall-ban.
# ---------------------------------------------------------------------------
HESTIA_FIREWALL = Path('/usr/local/hestia/data/firewall')
HESTIA_FIREWALL_LOCK = '/run/hestia-firewall.lock'
HESTIA_UNBAN = Path('/usr/local/hestia/bin/v-delete-firewall-ban')
FAIL2BAN_LOGS = (Path('/var/log/fail2ban.log'), Path('/var/log/fail2ban.log.1'))
FAIL2BAN_DB = Path('/var/lib/fail2ban/fail2ban.sqlite3')
FAIL2BAN_CONF = Path('/etc/fail2ban')
FAIL2BAN_SETTINGS_CACHE = Path('/run/smallguard8g/fail2ban-settings.json')
FAIL2BAN_DEFAULT_FINDTIME = 600
NEAR_BAN_MAX = 100
FAIL2BAN_LOG_LINES = 400_000
BANS_LIST_MAX = 500
HESTIA_KV_RE = re.compile(r"([A-Z0-9_]+)='([^']*)'")
F2B_EVENT_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+'
                          r'\[([^\]\s]{1,64})\]\s+(Ban|Unban)\s+([0-9A-Fa-f:.]{2,45})\s*$')
# « [jail] Found IP - date » (détection, date de la ligne analysée) ou « [jail] Ignore IP by ip » (exemption).
F2B_FOUND_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+'
                          r'\[([^\]\s]{1,64})\]\s+(Found|Ignore)\s+([0-9A-Fa-f:.]{2,45})'
                          r'(?:\s+-\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})|\s+by\s+(\w{1,20}))?\s*$')
F2B_DURATION_RE = re.compile(r'(\d+(?:\.\d+)?)\s*([a-z]*)')
F2B_UNITS = (('mo', 2629800), ('y', 31557600), ('w', 604800), ('d', 86400), ('h', 3600), ('m', 60), ('s', 1))
F2B_ERROR_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.\w+\s+\[\d+\]:\s+ERROR\s+(.*)$')
SYSTEM_DIRS = ('/usr/sbin', '/sbin', '/usr/bin', '/bin')


def system_tool(name):
    """Binaire système par chemin absolu : jamais de PATH hérité."""
    for folder in SYSTEM_DIRS:
        path = Path(folder) / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def tool_output(args, timeout=5):
    """Sortie d'une commande de lecture, ou None (absente, en erreur ou trop lente)."""
    binary = system_tool(args[0])
    if binary is None:
        return None
    try:
        done = subprocess.run([binary] + list(args[1:]), capture_output=True, text=True,
                              timeout=timeout, check=False, env={'LC_ALL': 'C', 'PATH': ':'.join(SYSTEM_DIRS)})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def hestia_records(path, limit=20_000):
    """Fichiers de données HestiaCP : une ligne KEY='valeur' par objet."""
    rows = []
    try:
        if path.is_symlink() or not path.is_file():
            return rows
        with path.open(encoding='utf-8', errors='replace') as stream:
            for line in stream:
                fields = dict(HESTIA_KV_RE.findall(line))
                if fields:
                    rows.append(fields)
                if len(rows) >= limit:
                    break
    except OSError:
        pass
    return rows


def valid_ip(value):
    """Adresse IPv4/IPv6 ou réseau CIDR, forme normalisée ; ValueError sinon."""
    import ipaddress
    if not isinstance(value, str) or len(value) > 49:
        raise ValueError('Adresse IP incorrecte.')
    try:
        if '/' in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError('Adresse IP incorrecte.') from None


def network_of(ip):
    """/24 en IPv4, /64 en IPv6 : repère les plages qui reviennent."""
    import ipaddress
    try:
        address = ipaddress.ip_address(ip.split('/')[0])
    except ValueError:
        return None
    return str(ipaddress.ip_network('{}/{}'.format(address, 24 if address.version == 4 else 64), strict=False))


def ipset_kernel_sets():
    """Listes chargées dans le noyau : {nom: {'entries', 'family'}} ; None si ipset est absent."""
    out = tool_output(['ipset', 'list', '-t'])
    if out is None:
        return None
    sets, name = {}, None
    for line in out.splitlines():
        key, _, value = line.partition(':')
        value = value.strip()
        if key == 'Name':
            name = value
            sets[name] = {'entries': 0, 'family': 'inet'}
        elif name and key == 'Header':
            sets[name]['family'] = 'inet6' if 'family inet6' in value else 'inet'
        elif name and key == 'Number of entries' and value.isdigit():
            sets[name]['entries'] = int(value)
    return sets


POLICY_RE = re.compile(r'^Chain (\S+) \(policy (DROP|REJECT) (\d+) packets, (\d+) bytes\)')
ADDRESS_RE = re.compile(r'^(?:[0-9.]+|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(?:/\d{1,3})?$')
NETWORK_KINDS = ('policy', 'rules', 'ipset', 'fail2ban')


def iptables_counters():
    """Compteurs iptables et ip6tables (filtre) : tout paquet rejeté, classé par origine.

    policy : politique par défaut (ports non ouverts) ; rules : règles DROP/REJECT de HestiaCP ;
    ipset : règles « match-set » ; fail2ban : chaînes fail2ban-*. Chaque paquet n'est compté
    qu'une fois : il s'arrête à la première règle qui le rejette.
    """
    sets, chains = {}, {}
    network = {kind: {'packets': 0, 'bytes': 0} for kind in NETWORK_KINDS}
    top, available = [], False
    for family, binary in (('v4', 'iptables'), ('v6', 'ip6tables')):
        out = tool_output([binary, '-w', '5', '-L', '-v', '-n', '-x'])
        if out is None:
            continue
        available = True
        chain = None
        for line in out.splitlines():
            if line.startswith('Chain '):
                chain = line.split()[1]
                policy = POLICY_RE.match(line)
                if policy:
                    network['policy']['packets'] += int(policy.group(3))
                    network['policy']['bytes'] += int(policy.group(4))
                    if int(policy.group(3)):
                        top.append({'family': family, 'chain': chain, 'target': 'politique ' + policy.group(2),
                                    'source': '', 'detail': '(port non ouvert)', 'kind': 'policy',
                                    'packets': int(policy.group(3)), 'bytes': int(policy.group(4))})
                continue
            parts = line.split()
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            packets, size, target = int(parts[0]), int(parts[1]), parts[2]
            if target not in ('DROP', 'REJECT'):
                continue
            found = re.search(r'match-set (\S+) src', line)
            if found:
                kind = 'ipset'
                item = sets.setdefault(found.group(1), {'packets': 0, 'bytes': 0})
                item['packets'] += packets
                item['bytes'] += size
            elif chain and chain.startswith('fail2ban-'):
                kind = 'fail2ban'
                item = chains.setdefault(chain[9:], {'rules': 0, 'packets': 0, 'bytes': 0})
                item['rules'] += 1
                item['packets'] += packets
                item['bytes'] += size
            else:
                kind = 'rules'
            network[kind]['packets'] += packets
            network[kind]['bytes'] += size
            if packets and kind != 'fail2ban':
                addresses = [i for i, token in enumerate(parts[3:], 3) if ADDRESS_RE.match(token)]
                source = parts[addresses[0]] if addresses else ''
                rest = parts[addresses[1] + 1:] if len(addresses) > 1 else []
                proto = parts[3] if len(parts) > 3 and parts[3] not in ('--',) else ''
                if proto and proto != 'all' and (not rest or rest[0] != proto):
                    rest = [proto] + rest
                detail = ' '.join(rest)[:120]
                top.append({'family': family, 'chain': chain or '', 'target': target, 'source': source,
                            'detail': detail, 'kind': kind, 'packets': packets, 'bytes': size})
    network['total'] = {'packets': sum(network[k]['packets'] for k in NETWORK_KINDS),
                        'bytes': sum(network[k]['bytes'] for k in NETWORK_KINDS)}
    network['available'] = available
    network['top'] = sorted(top, key=lambda item: -item['packets'])[:12]
    return sets, chains, network


def server_timezone(localtime=Path('/etc/localtime'), named=Path('/etc/timezone')):
    """Fuseau du serveur, celui des journaux Fail2ban : « Europe/Paris », sinon décalage « +01:00 »."""
    names = []
    with suppress(OSError, RuntimeError):
        names.append(str(localtime.resolve()).partition('/zoneinfo/')[2])
    with suppress(OSError):
        names.append(named.read_text(encoding='utf-8', errors='replace').strip())
    for name in names:
        name = re.sub(r'^(?:posix|right)/', '', name)
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_+-]{0,30}(?:/[A-Za-z0-9_+-]{1,30}){0,2}', name):
            return name
    offset = datetime.now().astimezone().strftime('%z')
    return offset[:3] + ':' + offset[3:5]


WEB_PORTS = frozenset((80, 443))
RULE_EXTRA_RE = re.compile(r'\b(?:ct)?state\b|\blimit\b|\brecent\b|\bconnlimit\b|!')


def rule_web_ports(text):
    """Ports web (80, 443) visés par une ligne d'iptables -L ; tous si la règle ne cite aucun port."""
    found = re.search(r'\bdports ([0-9:,]+)|\bdpts?:([0-9:]+)', text)
    if not found:
        return set(WEB_PORTS)
    ports = set()
    for part in (found.group(1) or found.group(2)).split(','):
        low, _, high = part.partition(':')
        if low.isdigit():
            ports |= {port for port in WEB_PORTS if int(low) <= port <= int(high if high.isdigit() else low)}
    return ports


def list_block_state(ip, member):
    """L'accès web de cette IP est-il coupé par l'une de ses listes ? Lu dans l'ordre réel d'INPUT.

    iptables s'arrête à la première règle qui correspond : une règle DROP placée après
    l'ACCEPT 80,443 ne bloque rien pour le web.
    """
    import ipaddress
    if not member:
        return {'state': 'none', 'by': [], 'reasons': {}}
    out = tool_output(['ip6tables' if ':' in ip else 'iptables', '-w', '5', '-L', '-v', '-n', '-x'])
    if out is None:
        return {'state': 'unknown', 'by': [], 'reasons': {}}
    address = ipaddress.ip_address(ip)
    pending, dropped, by, late, partial, accepted = set(WEB_PORTS), set(), [], set(), set(), set()
    chain = ''
    for line in out.splitlines():
        if line.startswith('Chain '):
            chain = line.split()[1]
            continue
        parts = line.split()
        if chain != 'INPUT' or len(parts) < 8 or not parts[0].isdigit():
            continue
        target, proto = parts[2], parts[3]
        addresses = [i for i, token in enumerate(parts[3:], 3) if ADDRESS_RE.match(token)]
        if target not in ('ACCEPT', 'DROP', 'REJECT') or len(addresses) < 2 or proto not in ('tcp', 'all', '6', '0'):
            continue
        # Interface précise (lo) ou condition supplémentaire (connexion établie, limite) : ne décide pas d'un nouvel accès.
        if parts[addresses[0] - 2] not in ('*', 'any'):
            continue
        text = re.sub(r'/\*.*?\*/', '', line.split(parts[addresses[1]], 1)[1] if addresses[0] != addresses[1] else line)
        if RULE_EXTRA_RE.search(text):
            continue
        try:
            if address not in ipaddress.ip_network(parts[addresses[0]], strict=False):
                continue
        except ValueError:
            continue
        found = re.search(r'match-set (\S+) src', text)
        name = found.group(1) if found else ''
        if found and name not in member:
            continue
        ports = rule_web_ports(text)
        if target == 'ACCEPT':
            if name:
                accepted.add(name)
            pending -= ports
            continue
        if name:
            if ports & pending:
                by.append(name)
            elif ports:
                late.add(name)
            else:
                partial.add(name)
        if ports & pending:
            dropped |= ports & pending if name else set()
            pending -= ports
    if dropped == WEB_PORTS:
        return {'state': 'blocked', 'by': sorted(set(by)), 'reasons': {}}
    declared = {}
    for row in hestia_records(HESTIA_FIREWALL / ('rules6.conf' if ':' in ip else 'rules.conf'), 2000):
        if row.get('IP', '').startswith('ipset:'):
            declared.setdefault(row['IP'][6:], []).append(row.get('SUSPENDED', 'no') == 'yes')
    reasons = {}
    for name in member:
        if name in by:
            reasons[name] = 'ne couvre pas à la fois les ports 80 et 443'
        elif name in accepted:
            reasons[name] = 'liste d’autorisation (ACCEPT)'
        elif name in late:
            reasons[name] = 'règle placée après l’ACCEPT web'
        elif name in partial:
            reasons[name] = 'règle limitée à d’autres ports que le web'
        elif name not in declared:
            reasons[name] = 'aucune règle ne l’utilise'
        elif all(declared[name]):
            reasons[name] = 'règle suspendue'
        else:
            reasons[name] = 'règle non chargée dans le pare-feu'
    return {'state': 'unblocked', 'by': [], 'reasons': reasons}


def f2b_seconds(value):
    """Durée Fail2ban (600, "10m", "1h 30m", "1d12h", "2 weeks") en secondes ; None si illisible."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if not isinstance(value, str) or len(value) > 60:
        return None
    text = value.strip().lower()
    if not text or re.sub(r'[\d.\sa-z+]', '', text):
        return None
    total = 0
    for number, unit in F2B_DURATION_RE.findall(text):
        factor = 1
        if unit:
            # « mo »/« mon »/« month » avant « m » (minutes), comme Fail2ban.
            factor = next((size for prefix, size in F2B_UNITS if unit.startswith(prefix)), None)
            if factor is None:
                return None
        total += float(number) * factor
    return int(total)


def fail2ban_config_stamp():
    """Empreinte de la configuration des jails : invalide le cache quand un fichier change."""
    parts = []
    extra = sorted((FAIL2BAN_CONF / 'jail.d').glob('*'))[:200] if (FAIL2BAN_CONF / 'jail.d').is_dir() else []
    for path in [FAIL2BAN_CONF / 'jail.conf', FAIL2BAN_CONF / 'jail.local'] + extra:
        try:
            info = path.stat()
            parts.append('{}:{}:{}'.format(path, info.st_mtime_ns, info.st_size))
        except OSError:
            continue
    return hashlib.sha256('\n'.join(parts).encode()).hexdigest()


def fail2ban_settings(now=None):
    """Seuil (maxretry), fenêtre (findtime) et exemptions (ignoreip) de chaque jail.

    Lus par « fail2ban-client -d » (configuration, lecture seule), mis en cache une heure
    tant que les fichiers de jails ne changent pas. None si Fail2ban est absent ou illisible.
    """
    import ast
    now = int(now or datetime.now().timestamp())
    stamp = fail2ban_config_stamp()
    cache = FAIL2BAN_SETTINGS_CACHE
    try:
        info = cache.lstat()
        if cache.is_file() and not cache.is_symlink() and info.st_uid == os.geteuid() and not info.st_mode & 0o022:
            data = json.loads(cache.read_text(encoding='utf-8'))
            if data.get('stamp') == stamp and 0 <= now - int(data.get('time', 0)) < 3600 and isinstance(data.get('jails'), dict):
                return data['jails']
    except (OSError, ValueError, TypeError):
        pass
    dump = tool_output(['fail2ban-client', '-d'], timeout=20)
    if dump is None:
        return None
    jails = {}
    for line in dump.splitlines()[:50_000]:
        line = line.strip()
        if not line.startswith("['set', ") or len(line) > 4000:
            continue
        try:
            command = ast.literal_eval(line)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            continue
        if not isinstance(command, list) or len(command) < 4 or not all(isinstance(part, (str, int)) for part in command):
            continue
        jail, option = str(command[1])[:64], command[2]
        if option not in ('maxretry', 'findtime', 'addignoreip'):
            continue
        entry = jails.setdefault(jail, {'maxretry': None, 'findtime': None, 'ignoreip': []})
        if option == 'maxretry':
            with suppress(ValueError):
                entry['maxretry'] = max(1, int(command[3]))
        elif option == 'findtime':
            entry['findtime'] = f2b_seconds(command[3])
        else:
            entry['ignoreip'] = (entry['ignoreip'] + [str(part)[:80] for part in command[3:]])[:200]
    try:
        cache.parent.mkdir(mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile('w', dir=str(cache.parent), delete=False, encoding='utf-8') as handle:
            json.dump({'stamp': stamp, 'time': now, 'jails': jails}, handle)
        os.chmod(handle.name, 0o600)
        os.replace(handle.name, str(cache))
    except OSError:
        pass
    return jails


def ip_exempt(ip, entries):
    """L'IP figure-t-elle dans une liste ignoreip (adresses et réseaux ; noms d'hôte ignorés) ?"""
    import ipaddress
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in entries or []:
        try:
            if address in ipaddress.ip_network(str(entry), strict=False):
                return True
        except ValueError:
            continue
    return False


F2B_PRIOR_RE = re.compile(r'\[([^\]\s]{1,64})\]\s+Ban\s')
F2B_HTTP_RE = re.compile(r'"([A-Z]{3,10}) ([^ "?#]{1,300})[^"]{0,2000}"')
F2B_GUARD_RE = re.compile(r'SG8G\|(?:[^|]*\|){3}([A-Z0-9_-]{2,40})\|')
BAN_AREAS = {'WEB': 'Sites web', 'SG8G': 'Sites web', 'SSH': 'Connexion SSH', 'MAIL': 'Messagerie', 'FTP': 'FTP',
             'DB': 'Base de données', 'HESTIA': 'Panneau HestiaCP', 'RECIDIVE': 'Récidive'}


def ban_source(data):
    """Cause d'un ban, lue dans les lignes de journal que Fail2ban conserve avec lui (dix au plus).

    Rend {'jails': bans précédents (récidive), 'text': signature SmallGuard, requête ou service}.
    Les paramètres d'URL et les noms de compte ne sont pas repris.
    """
    empty = {'jails': {}, 'text': ''}
    try:
        if isinstance(data, bytes):
            data = data.decode('utf-8', 'replace')
        data = json.loads(data) if isinstance(data, str) and len(data) < 1_000_000 else {}
        matches = data.get('matches') if isinstance(data, dict) else None
    except (ValueError, RecursionError):
        return empty
    if not isinstance(matches, list):
        return empty
    prior, rules, requests, services = Counter(), Counter(), Counter(), Counter()
    for match in matches[-50:]:
        line = ''.join(str(part) for part in match) if isinstance(match, list) else str(match)
        line = line[:4000]
        guard, before, http = F2B_GUARD_RE.search(line), F2B_PRIOR_RE.search(line), F2B_HTTP_RE.search(line)
        if guard:
            rules[guard.group(1)] += 1
        elif before:
            prior[before.group(1)] += 1
        elif http:
            requests[http.group(1) + ' ' + ''.join(c if c.isprintable() else '?' for c in http.group(2))[:80]] += 1
        elif 'sshd' in line:
            services['Connexion SSH refusée'] += 1
        elif 'dovecot' in line or 'exim' in line or 'authenticator failed' in line:
            services['Connexion messagerie refusée'] += 1
    text = ''
    for found, prefix in ((rules, 'SmallGuard '), (requests, ''), (services, '')):
        if found:
            text = prefix + found.most_common(1)[0][0]
            others = len(found) - 1
            if others:
                text += ' et {} autre{}'.format(others, 's' if others > 1 else '')
            break
    return {'jails': dict(prior.most_common(5)), 'text': text}


def fail2ban_current(now):
    """Bans en cours d'après la base de Fail2ban (lecture seule) ; None si illisible."""
    import sqlite3
    if FAIL2BAN_DB.is_symlink() or not FAIL2BAN_DB.is_file():
        return None
    try:
        db = sqlite3.connect('file:{}?mode=ro'.format(FAIL2BAN_DB), uri=True, timeout=3)
    except sqlite3.Error:
        return None
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        # bips (0.11+) garde le dernier ban de chaque IP par jail ; bans garde l'historique.
        table = 'bips' if 'bips' in tables else 'bans'
        columns = {row[1] for row in db.execute('PRAGMA table_info({})'.format(table))}
        count = 'bancount' if 'bancount' in columns else '1'
        data = 'data' if 'data' in columns else 'NULL'
        rows = db.execute('SELECT jail, ip, MAX(timeofban), bantime, {}, {} FROM {} GROUP BY jail, ip'.format(count, data, table)).fetchall()
        jails = []
        if 'jails' in tables:
            jails = sorted(row[0] for row in db.execute('SELECT name FROM jails WHERE enabled = 1'))
    except sqlite3.Error:
        return None
    finally:
        db.close()
    current = []
    stored = {(row[0], row[1]): row[5] for row in rows}
    for jail, ip, start, bantime, bancount, details in rows:
        if not isinstance(start, int) or not isinstance(bantime, int):
            continue
        if bantime >= 0 and start + bantime <= now:
            continue
        source = ban_source(details)
        if source['jails'] and not source['text']:
            # Récidive : cause du dernier ban connu dans la jail la plus souvent en cause.
            source['text'] = ban_source(stored.get((next(iter(source['jails'])), ip)))['text']
        current.append({'jail': str(jail)[:64], 'ip': str(ip)[:49], 'since': start, 'source': source,
                        'until': None if bantime < 0 else start + bantime, 'count': int(bancount or 1)})
    return {'bans': current, 'jails': jails}


def fail2ban_history(hours, now, settings=None, focus=None):
    """Ban/Unban de fail2ban.log (et .1) sur la fenêtre, lecture depuis la fin, bornée.

    Détections (« Found ») : comptées par jail et par IP dans la fenêtre findtime de la jail,
    après le dernier ban (Fail2ban remet le compteur à zéro au ban). Avec focus, toutes les
    détections de cette IP sur la période sont aussi comptées.
    """
    start = now - hours * 3600
    settings = settings or {}
    windows = {jail: values.get('findtime') or FAIL2BAN_DEFAULT_FINDTIME for jail, values in settings.items()}
    watch_start = now - min(hours * 3600, max([FAIL2BAN_DEFAULT_FINDTIME] + list(windows.values())))
    watch_text = datetime.fromtimestamp(watch_start).strftime('%Y-%m-%d %H:%M:%S')
    # Filtre bon marché avant l'expression : date de la ligne comparée en texte à la fenêtre de sa jail.
    cutoff = {jail: datetime.fromtimestamp(now - window).strftime('%Y-%m-%d %H:%M:%S') for jail, window in windows.items()}
    default_cutoff = datetime.fromtimestamp(now - FAIL2BAN_DEFAULT_FINDTIME).strftime('%Y-%m-%d %H:%M:%S')
    start_text = datetime.fromtimestamp(start).strftime('%Y-%m-%d %H:%M:%S')
    watched, banned_at, ignored = {}, {}, {}
    focus_found = Counter()
    daily = hours > 48
    width = 86400 if daily else 3600
    slots = (hours + 23) // 24 if daily else hours
    buckets = [0] * slots
    recent = deque(maxlen=60)
    ips, ip_jails, ip_last = Counter(), {}, {}
    focus_events = []
    jails, nets, net_ips = Counter(), Counter(), {}
    bans = unbans = 0
    errors = deque(maxlen=5)
    read_any = False
    for path in FAIL2BAN_LOGS:
        if path.is_symlink() or not path.is_file():
            continue
        read_any = True
        finished = False
        skipped = 0
        for line in iter_recent_lines(path, FAIL2BAN_LOG_LINES):
            mark = line.find('] Found ')
            if mark < 0:
                mark = line.find('] Ignore ')
            if mark > 0 and line[:19] >= start_text and ((focus and focus in line) or line[:19] >= watch_text):
                head = line[:19]
                jail = line[line.rfind('[', 0, mark) + 1:mark]
                if not (focus and focus in line) and head < cutoff.get(jail, default_cutoff) and '] Ignore ' not in line:
                    continue
                detected = F2B_FOUND_RE.match(line)
                if detected:
                    jail, kind, ip = detected.group(2), detected.group(3), detected.group(4)
                    key = (jail, ip)
                    if kind == 'Ignore':
                        ignored.setdefault(key, detected.group(6) or 'ip')
                        continue
                    try:
                        seen = datetime.strptime(detected.group(5) or detected.group(1), '%Y-%m-%d %H:%M:%S').timestamp()
                    except ValueError:
                        continue
                    if focus and ip == focus:
                        focus_found[jail] += 1
                    if seen <= banned_at.get(key, 0) or seen < now - windows.get(jail, FAIL2BAN_DEFAULT_FINDTIME) or seen > now + 60:
                        continue
                    item = watched.get(key)
                    if item is None:
                        if len(watched) >= 50_000:
                            continue
                        item = watched[key] = {'count': 0, 'first': int(seen), 'last': int(seen)}
                    item['count'] += 1
                    item['first'] = min(item['first'], int(seen))
                    item['last'] = max(item['last'], int(seen))
                continue
            if 'Ban ' not in line and 'Unban ' not in line and 'ERROR' not in line:
                # Arrêt anticipé : une ligne ordinaire sur 500 suffit pour savoir où l'on en est.
                skipped += 1
                if skipped % 500 == 0 and line[:4].isdigit() and len(line) > 19:
                    try:
                        if datetime.strptime(line[:19], '%Y-%m-%d %H:%M:%S').timestamp() < start - 600:
                            finished = True
                            break
                    except ValueError:
                        pass
                continue
            found = F2B_EVENT_RE.match(line)
            failed = None if found else F2B_ERROR_RE.match(line)
            stamp_text = found.group(1) if found else (failed.group(1) if failed else None)
            if stamp_text is None:
                continue
            try:
                stamp = datetime.strptime(stamp_text, '%Y-%m-%d %H:%M:%S').timestamp()
            except ValueError:
                continue
            if stamp < start - 600:
                finished = True
                break
            if stamp < start or stamp > now + 60:
                continue
            if failed:
                if 'ban' in failed.group(2).lower():
                    errors.appendleft({'time': int(stamp), 'text': failed.group(2)[:200]})
                continue
            jail, action, ip = found.group(2), found.group(3), found.group(4)
            if action == 'Ban':
                # Lecture à rebours : le premier Ban rencontré est le plus récent.
                banned_at.setdefault((jail, ip), stamp)
            if len(recent) < recent.maxlen:
                recent.append({'time': int(stamp), 'action': action, 'jail': jail, 'ip': ip})
            if focus and ip == focus and len(focus_events) < 60:
                focus_events.append({'time': int(stamp), 'action': action, 'jail': jail, 'ip': ip})
            if action == 'Unban':
                unbans += 1
                continue
            bans += 1
            buckets[min(slots - 1, int((stamp - start) // width))] += 1
            ips[ip] += 1
            ip_jails.setdefault(ip, set()).add(jail)
            ip_last[ip] = max(ip_last.get(ip, 0), int(stamp))
            jails[jail] += 1
            net = network_of(ip)
            if net:
                nets[net] += 1
                net_ips.setdefault(net, set()).add(ip)
        if finished:
            break
    detections = []
    for (jail, ip), item in watched.items():
        limit = (settings.get(jail) or {}).get('maxretry')
        detections.append({'jail': jail, 'ip': ip, 'count': item['count'], 'first': item['first'], 'last': item['last'],
                           'maxretry': limit, 'findtime': windows.get(jail, FAIL2BAN_DEFAULT_FINDTIME),
                           'left': None if limit is None else max(0, limit - item['count']),
                           'ignored': ignored.get((jail, ip))})
    near = [item for item in detections
            if item['maxretry'] and not item['ignored'] and item['count'] >= max(1, item['maxretry'] - 2)]
    near.sort(key=lambda item: (-item['count'] / item['maxretry'], -item['last']))
    return {
        'available': read_any, 'daily': daily, 'buckets': buckets, 'bans': bans, 'unbans': unbans,
        'unique_ips': len(ips), 'recent': list(recent),
        'top_ips': [{'ip': ip, 'bans': n, 'jails': sorted(ip_jails[ip]), 'last': ip_last[ip]}
                    for ip, n in ips.most_common(10)],
        'top_jails': [{'jail': jail, 'bans': n} for jail, n in jails.most_common(12)],
        'top_networks': [{'network': net, 'bans': n, 'ips': len(net_ips[net])}
                         for net, n in nets.most_common(30) if len(net_ips[net]) > 1][:10],
        'errors': list(errors),
        'near': near[:NEAR_BAN_MAX], 'near_total': len(near), 'thresholds': bool(settings),
        'focus': None if not focus else {
            'detections': sorted((item for item in detections if item['ip'] == focus), key=lambda item: -item['last']),
            'bans': ips.get(focus, 0), 'events': focus_events,
            'found': sum(focus_found.values()), 'by_jail': dict(focus_found.most_common(20)),
            'ignored': sorted({jail for (jail, ip) in ignored if ip == focus})},
    }


def firewall_enabled():
    """FIREWALL_SYSTEM de hestia.conf : le pare-feu HestiaCP applique les bans."""
    for row in hestia_records(HESTIA_CONF, 500):
        if 'FIREWALL_SYSTEM' in row:
            return bool(row['FIREWALL_SYSTEM'])
    return False


def hestia_ipsets(kernel, counters):
    """Listes déclarées dans HestiaCP, avec règles, entrées chargées et paquets bloqués."""
    rules = {}
    for name in ('rules.conf', 'rules6.conf'):
        for row in hestia_records(HESTIA_FIREWALL / name, 2000):
            target = row.get('IP', '')
            if target.startswith('ipset:'):
                rules.setdefault(target[6:], []).append({
                    'action': row.get('ACTION', '')[:10], 'protocol': row.get('PROTOCOL', '')[:10],
                    'port': row.get('PORT', '')[:60], 'comment': row.get('COMMENT', '')[:80],
                    'suspended': row.get('SUSPENDED', 'no') == 'yes'})
    lists = []
    for row in hestia_records(HESTIA_FIREWALL / 'ipset.conf', 500):
        name = row.get('LISTNAME', '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', name):
            continue
        source = row.get('SOURCE', '')
        kind = 'script' if source.startswith('script:') else 'file' if source.startswith('file:') else 'url'
        if 'blacklist' in source:
            kind = 'blacklist'
        elif '/country/' in source:
            kind = 'country'
        loaded = kernel.get(name) if kernel is not None else None
        hits = counters.get(name, {})
        lists.append({
            'name': name, 'version': row.get('IP_VERSION', 'v4')[:4], 'source': source[:300], 'kind': kind,
            'autoupdate': row.get('AUTOUPDATE', 'no') == 'yes', 'suspended': row.get('SUSPENDED', 'no') == 'yes',
            'date': row.get('DATE', '')[:10], 'time': row.get('TIME', '')[:8],
            'loaded': loaded is not None, 'entries': loaded['entries'] if loaded else None,
            'rules': rules.get(name, []), 'packets': hits.get('packets'), 'bytes': hits.get('bytes'), 'declared': True})
    # Listes du noyau ou des règles iptables absentes de HestiaCP (action ipset de Fail2ban, outil tiers) :
    # affichées aussi, pour que la somme du tableau égale le compteur « Listes IP ».
    declared = {item['name'] for item in lists}
    for name in sorted(set(kernel or {}) | set(counters)):
        if name in declared or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', name):
            continue
        if name.endswith('-tmp') and name not in counters:
            continue  # copie de travail de HestiaCP pendant une mise à jour
        loaded = (kernel or {}).get(name)
        hits = counters.get(name, {})
        lists.append({
            'name': name, 'version': 'v6' if loaded and loaded.get('family') == 'inet6' else 'v4', 'source': '',
            'kind': 'fail2ban' if name.startswith('f2b-') else 'other', 'autoupdate': False, 'suspended': False,
            'date': '', 'time': '', 'loaded': loaded is not None, 'entries': loaded['entries'] if loaded else None,
            'rules': [], 'packets': hits.get('packets'), 'bytes': hits.get('bytes'), 'declared': False})
    # Même ordre que le panneau : la liste qui rejette le plus en tête.
    lists.sort(key=lambda item: (-(item['packets'] or 0), -(item['entries'] or 0), item['name']))
    return lists


def bans_overview(hours=24, now=None):
    """Synthèse « Bannissements » : bans en cours, historique Fail2ban, listes ipset, SmallGuard."""
    root_required()
    if hours not in (24, 168):
        raise ValueError('Période incorrecte (24 ou 168 heures).')
    now = int(now or datetime.now().timestamp())
    kernel = ipset_kernel_sets()
    set_counters, chain_counters, network = iptables_counters()
    lists = hestia_ipsets(kernel, set_counters)
    hestia_bans = [{'ip': row.get('IP', '')[:49], 'chain': row.get('CHAIN', '')[:32],
                    'date': row.get('DATE', '')[:10], 'time': row.get('TIME', '')[:8]}
                   for row in hestia_records(HESTIA_FIREWALL / 'banlist.conf')]
    f2b = fail2ban_current(now)
    # Une ligne par IP : chaînes HestiaCP et jails Fail2ban réunies.
    merged = {}
    for ban in hestia_bans:
        item = merged.setdefault(ban['ip'], {'ip': ban['ip'], 'chains': [], 'jails': [], 'since': None, 'until': None, 'count': 1})
        item['chains'].append(ban['chain'])
        try:
            stamp = int(datetime.strptime(ban['date'] + ' ' + ban['time'], '%Y-%m-%d %H:%M:%S').timestamp())
            item['since'] = max(item['since'] or 0, stamp)
        except ValueError:
            pass
    for ban in (f2b or {}).get('bans', []):
        item = merged.setdefault(ban['ip'], {'ip': ban['ip'], 'chains': [], 'jails': [], 'since': None, 'until': None, 'count': 1})
        item['jails'].append(ban['jail'])
        item['since'] = max(item['since'] or 0, ban['since'])
        if ban['until'] is None or item['until'] == 'permanent':
            item['until'] = 'permanent'
        else:
            item['until'] = max(item['until'] or 0, ban['until'])
        item['count'] = max(item['count'], ban['count'])
    current = sorted(merged.values(), key=lambda item: -(item['since'] or 0))
    by_ip = {}
    for ban in (f2b or {}).get('bans', []):
        by_ip.setdefault(ban['ip'], []).append(ban)
    for item in current:
        item['chains'] = sorted(set(item['chains']))
        item['jails'] = sorted(set(item['jails']))
        # Le ban le plus parlant : celui qui a une cause connue, récidive d'abord.
        known = [ban['source'] for ban in by_ip.get(item['ip'], [])]
        known.sort(key=lambda source: (not source['jails'], not source['text']))
        item['source'] = known[0] if known else {'jails': {}, 'text': ''}
        item['area'] = next((BAN_AREAS[chain] for chain in item['chains'] if chain in BAN_AREAS and chain != 'RECIDIVE'), '')
    settings = fail2ban_settings(now)
    history = fail2ban_history(hours, now, settings)
    banned_now = {(ban['jail'], ban['ip']) for ban in (f2b or {}).get('bans', [])}
    history['near'] = [item for item in history['near'] if (item['jail'], item['ip']) not in banned_now
                       and not ip_exempt(item['ip'], (settings or {}).get(item['jail'], {}).get('ignoreip'))]
    try:
        guard = log_stats(hours, None if now is None else datetime.fromtimestamp(now, timezone.utc))
        smallguard = {'total': guard['total'], 'unique_ips': guard['unique_ips'], 'capped': guard['capped']}
    except (RuntimeError, ValueError, OSError):
        smallguard = None
    chains = sorted(({'chain': name, **values} for name, values in chain_counters.items()),
                    key=lambda item: -item['rules'])
    enabled = firewall_enabled()
    health = []
    if not enabled:
        health.append({'level': 'bad', 'text': 'Pare-feu HestiaCP désactivé : les bans Fail2ban via HestiaCP ne sont pas appliqués.'})
    if not network['available']:
        health.append({'level': 'warn', 'text': 'iptables illisible : compteurs réseau indisponibles.'})
    if f2b is None:
        health.append({'level': 'warn', 'text': 'Base Fail2ban illisible : bans en cours limités à la liste HestiaCP.'})
    if not history['available']:
        health.append({'level': 'warn', 'text': 'Journal Fail2ban introuvable : historique indisponible.'})
    if history['errors']:
        health.append({'level': 'bad', 'text': 'Erreurs de ban dans le journal Fail2ban : {}'.format(history['errors'][0]['text'])})
    for item in lists:
        if item['suspended'] or not item['declared']:
            continue
        if kernel is not None and not item['loaded']:
            health.append({'level': 'warn', 'text': 'Liste {} déclarée mais absente du noyau.'.format(item['name'])})
        elif not any(not rule['suspended'] for rule in item['rules']):
            health.append({'level': 'warn', 'text': 'Liste {} chargée mais utilisée par aucune règle active.'.format(item['name'])})
    if settings is None and f2b is not None:
        health.append({'level': 'warn', 'text': 'Seuils Fail2ban illisibles (fail2ban-client -d) : « Proches du ban » indisponible.'})
    banned_jails = {jail['jail'] for jail in history['top_jails']}
    idle = [jail for jail in (f2b or {}).get('jails', []) if jail not in banned_jails]
    return {
        'hours': hours, 'now': now, 'timezone': server_timezone(), 'firewall': enabled, 'ipset_available': kernel is not None, 'network': network,
        'current': current[:BANS_LIST_MAX], 'current_total': len(current),
        'chains': chains, 'lists': lists, 'jails': (f2b or {}).get('jails', []), 'idle_jails': idle,
        'history': history, 'smallguard': smallguard, 'health': health,
    }


def ip_lookup(ip, now=None):
    """Tout ce que le serveur sait d'une IP : bans, listes, historique Fail2ban, blocages SmallGuard."""
    root_required()
    ip = valid_ip(ip)
    now = int(now or datetime.now().timestamp())
    chains = sorted({row.get('CHAIN', '')[:32] for row in hestia_records(HESTIA_FIREWALL / 'banlist.conf')
                     if row.get('IP') == ip})
    f2b = fail2ban_current(now)
    jails = [ban for ban in (f2b or {}).get('bans', []) if ban['ip'] == ip]
    member = []
    kernel = ipset_kernel_sets() or {}
    family = 'inet6' if ':' in ip else 'inet'
    binary = system_tool('ipset')
    for name, info in sorted(kernel.items()):
        if not binary or '/' in ip or info['family'] != family or name.endswith('-tmp'):
            continue
        try:
            if subprocess.run([binary, 'test', name, ip], capture_output=True, timeout=3, check=False).returncode == 0:
                member.append(name)
        except (OSError, subprocess.TimeoutExpired):
            pass
    settings = fail2ban_settings(now) if '/' not in ip else None
    history = fail2ban_history(168, now, settings, focus=ip if '/' not in ip else None)
    focus = history['focus'] or {'detections': [], 'found': 0, 'by_jail': {}, 'ignored': [], 'bans': 0, 'events': []}
    banned_jails = {ban['jail'] for ban in jails}
    detections = [item for item in focus['detections'] if item['jail'] not in banned_jails]
    exempt = sorted({jail for jail, values in (settings or {}).items() if '/' not in ip and ip_exempt(ip, values.get('ignoreip'))}
                    | set(focus['ignored']))
    for item in detections:
        if item['jail'] in exempt and not item['ignored']:
            item['ignored'] = 'ignoreip'
    try:
        blocks = log_events(ip=ip, limit=20) if '/' not in ip else []
    except (RuntimeError, ValueError, OSError):
        blocks = []
    return {'ip': ip, 'chains': chains, 'jails': jails, 'lists': member, 'list_state': list_block_state(ip, member), 'events': focus['events'],
            'bans_7d': focus['bans'],
            'smallguard': blocks, 'network': network_of(ip),
            'detections': detections, 'found_7d': focus['found'], 'found_by_jail': focus['by_jail'],
            'exempt': exempt, 'exempt_all': bool(settings) and set(settings) <= set(exempt),
            'thresholds': settings is not None}


def unban_ip(ip):
    """Débannit partout : jails Fail2ban d'abord (leurs actions retirent le ban HestiaCP), puis HestiaCP.

    Les listes ipset ne sont jamais modifiées : elles sont reconstruites depuis leur source.
    """
    root_required()
    ip = valid_ip(ip)
    done = {'ip': ip, 'fail2ban': False, 'hestia': False}
    client = system_tool('fail2ban-client')
    if client:
        try:
            result = subprocess.run([client, 'unban', ip], capture_output=True, text=True, timeout=60, check=False)
            done['fail2ban'] = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    remaining = [row for row in hestia_records(HESTIA_FIREWALL / 'banlist.conf') if row.get('IP') == ip]
    command = HESTIA_UNBAN
    flock = system_tool('flock')
    if remaining and command.is_file() and flock:
        result = subprocess.run([flock, '-w', '30', HESTIA_FIREWALL_LOCK, str(command), ip, 'ALL'],
                                capture_output=True, text=True, timeout=60, check=False)
        if result.returncode != 0:
            raise RuntimeError('HestiaCP : ' + (result.stdout + result.stderr).strip()[:300])
        done['hestia'] = True
    done['still_banned'] = sorted({row.get('CHAIN', '') for row in hestia_records(HESTIA_FIREWALL / 'banlist.conf')
                                   if row.get('IP') == ip})
    return done


def engine_status(raw=None):
    """État du moteur pour le panneau ; jamais d'exception si les règles sont illisibles."""
    try:
        count = len(compiled_rules(raw if raw is not None else load_rules())[0])
    except (RuntimeError, ValueError, OSError):
        count = 0
    return {'ready': count > 0, 'version': '1.5', 'module_version': GENERATOR_VERSION,
            'log_days': 30, 'embedded': True, 'signature_count': count,
            'fail2ban_filter': fail2ban_filter_state(), 'pma_nginx': nginx_db_tools_served()}


def panel_data():
    """Chargement du panneau : un seul processus privilégié au lieu de trois (domains, catalogue, status).

    Chaque partie échoue seule : l'erreur est rendue à côté, le reste est servi.
    """
    root_required()
    out = {'domains': None, 'domains_error': '', 'catalogue': [], 'catalogue_error': ''}
    raw = None
    try:
        raw = load_rules()
        out['catalogue'] = rules_catalogue(raw)
    except (RuntimeError, ValueError, OSError, UnicodeError) as exc:
        out['catalogue_error'] = str(exc)
    try:
        out['domains'] = domain_list()
    except (RuntimeError, ValueError, OSError, UnicodeError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        out['domains_error'] = str(exc)
    out['status'] = engine_status(raw) if raw is not None else engine_status()
    return out


def json_output(value):
    print(json.dumps(value, ensure_ascii=False, separators=(',',':')))


def main():
    p = argparse.ArgumentParser(description='SmallGuard 8G - administration Apache/HestiaCP')
    sub = p.add_subparsers(dest='cmd', required=True)
    act = sub.add_parser('enable', help='Protéger un domaine')
    act.add_argument('user'); act.add_argument('domain')
    act.add_argument('--with', dest='with_options', action='append', choices=sorted(ALL_OPTIONS), default=[])
    act.add_argument('--without', action='append', choices=sorted(ALL_OPTIONS), default=[])
    act.add_argument('--skip-group', action='append', choices=['QS','URI','UA','RH','REF','METHOD'], default=[])
    act.add_argument('--skip-rule', action='append', default=[])
    act.add_argument('--enable-rule', action='append', default=[])
    act.add_argument('--except', dest='exceptions', action='append', default=[],
                     help='RULE_ID|METHOD|/chemin exact, maximum 24')
    off = sub.add_parser('disable', help='Désactiver SmallGuard sur un domaine')
    off.add_argument('user'); off.add_argument('domain')
    again = sub.add_parser('reapply', help='Régénérer les domaines protégés après une mise à jour, réglages conservés')
    again.add_argument('--list', dest='list_only', action='store_true', help='Lister seulement')
    again.add_argument('--all', dest='everything', action='store_true', help='Tous les domaines protégés, même à jour')
    sub.add_parser('catalogue', help='Lister les catégories et règles nommées')
    dom = sub.add_parser('domains', help='Inventaire des domaines au format JSON')
    dom.add_argument('--user', help='Limiter à un compte HestiaCP')
    d = sub.add_parser('diagnose', help='Diagnostiquer un domaine')
    d.add_argument('user'); d.add_argument('domain')
    sub.add_parser('purge', help='Purger les journaux')
    sub.add_parser('status', help='État du moteur au format JSON')
    sub.add_parser('panel', help='Domaines, catalogue et état du moteur en un appel (JSON, panneau)')
    st = sub.add_parser('stats', help='Synthèse des blocages récents au format JSON')
    st.add_argument('--hours', type=int, default=24)
    st.add_argument('--domain', help='Limiter la synthèse à un domaine')
    l = sub.add_parser('logs', help='Lire les dernières détections')
    l.add_argument('--domain'); l.add_argument('--rule'); l.add_argument('--ip'); l.add_argument('--url'); l.add_argument('--limit', type=int, default=50)
    l.add_argument('--json', action='store_true')
    l.add_argument('--since'); l.add_argument('--until')
    b = sub.add_parser('bans', help='Bannissements : pare-feu, listes ipset, Fail2ban (JSON)')
    b.add_argument('--hours', type=int, choices=[24, 168], default=24)
    lk = sub.add_parser('lookup', help='Tout sur une IP (JSON)')
    lk.add_argument('ip')
    ub = sub.add_parser('unban', help='Débannir une IP de Fail2ban et du pare-feu HestiaCP')
    ub.add_argument('ip')
    args = p.parse_args()
    try:
        if args.cmd == 'enable':
            options = list(DEFAULT_OPTIONS)
            options = [x for x in options if x not in args.without]
            options.extend(args.with_options)
            options = list(dict.fromkeys(options))
            if '8G-COOKIE-001' in args.enable_rule:
                raise ValueError('8G-COOKIE-001 a été retirée du moteur SmallGuard.')
            skip = set(DEFAULT_SKIP_RULES) | set(args.skip_rule)
            skip -= set(args.enable_rule)
            excepts = []
            for value in args.exceptions:
                parts = value.split('|', 2)
                if len(parts) != 3:
                    raise ValueError('Exception attendue : REGLE|METHODE|/chemin')
                excepts.append(dict(zip(('rule', 'method', 'path'), parts)))
            apply(args.user, args.domain, options, False, args.skip_group, sorted(skip), excepts)
        elif args.cmd == 'disable': apply(args.user, args.domain, [], True)
        elif args.cmd == 'reapply':
            sys.exit(print_reapply(reapply(args.everything, args.list_only), args.list_only))
        elif args.cmd == 'logs':
            root_required()
            events = log_events(args.domain, args.rule, args.limit, args.since, args.until, args.ip, args.url)
            if args.json:
                json_output(events)
            else:
                for event in events:
                    print(json.dumps(event, ensure_ascii=False))
        elif args.cmd == 'domains': json_output(domain_list(args.user))
        elif args.cmd == 'diagnose': json_output(diagnose(args.user, args.domain))
        elif args.cmd == 'purge': purge_logs(); json_output({'ok':True})
        elif args.cmd == 'stats':
            root_required()
            json_output(log_stats(args.hours, domain=args.domain))
        elif args.cmd == 'status':
            root_required()
            json_output(engine_status())
        elif args.cmd == 'panel': json_output(panel_data())
        elif args.cmd == 'bans': json_output(bans_overview(args.hours))
        elif args.cmd == 'lookup': json_output(ip_lookup(args.ip))
        elif args.cmd == 'unban':
            with exclusive_lock():
                json_output(unban_ip(args.ip))
        elif args.cmd == 'catalogue':
            json_output(rules_catalogue(load_rules()))
    except (ValueError, RuntimeError, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        print('ERREUR : ' + str(exc), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
