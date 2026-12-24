# Mesures

[English](../en/benchmarks.md) · [Retour au README](../../README.fr.md)

Tout a été mesuré sur un banc local : Apache 2.4.58, 2 vCPU, application PHP volontairement vulnérable. Les chiffres changeront d'un serveur à l'autre. La version mesurée est indiquée à chaque fois ; ce qui n'a pas été refait depuis est signalé.

## Détection et faux positifs (v0.4.23)

223 requêtes d'attaque, dont 4 en POST, et 156 requêtes légitimes : recherches accentuées, retours de paiement, API REST, Gutenberg, navigateurs courants, chemins ressemblants.

| Variante | Attaques bloquées | Légitimes bloquées | Latence ajoutée, avec paramètres | Débit, 8 clients |
|---|---|---|---|---|
| Sans protection | 2 | 0 | — | 9 144 req/s |
| SmallGuard, par défaut | 217 | 0 | 0,35 ms | 4 599 req/s |
| SmallGuard, toutes options | 218 | 2 (Apache Decode) | 0,40 ms | 3 720 req/s |
| ModSecurity + OWASP CRS 3.3.5, PL1 | 138 | 7 | 1,52 ms | 907 req/s |
| SmallGuard + CRS | 221 | 7 | 1,76 ms | 794 req/s |

- Le corpus a été construit en écrivant SmallGuard : il lui est favorable.
- CRS couvre les corps POST (4 sur 4), SmallGuard non (0 sur 4).
- Rejoué en v0.4.40 sans les POST : 217 sur 219, et 0 sur 156. Pas rejoué depuis.

## Essais officiels d'OWASP CRS 4.32 (v0.4.48)

Les essais du niveau 1 de CRS, rejoués en GET. Sur les 938 qui concernent PHP sous Linux, SmallGuard en refuse **522** (371 avant la 0.4.48). CRS reste donc plus large, avec un coût et des faux positifs plus élevés dans la comparaison ci-dessus.

## Faux positifs à grande échelle

- **101 809 phrases en neuf langues** envoyées comme recherches (v0.4.48) : 145 refusées par les règles SmallGuard, pour l'essentiel des lignes de commande, du code et des chemins système.
- **900 000 jetons aléatoires** façon paiement (base64, base64url, hexadécimal, JWT, HMAC) pour régler les signatures par défaut.
- **Cas connu** : `8G-QS-040` refuse 16 recherches françaises sur 40 contenant une apostrophe suivie de « set », « alter », « cast » ou « script ».

## Outils offensifs (v0.4.23)

| Outil | Sans protection | SmallGuard, par défaut | ModSecurity CRS |
|---|---|---|---|
| sqlmap 1.10, paramètres GET | 2 injectables sur 2 | 0 sur 2 | 1 sur 2 |
| sqlmap, formulaire POST | injectable | injectable (corps non inspecté) | bloqué |
| Wapiti 3 | SQL en GET et POST, XSS, commandes, traversée | SQL en POST, HTML sans script | commandes, HTML |
| Nikto 2.6 | 18 constats | 11 | 17 |

Trois contournements trouvés par Wapiti sur la 0.4.22 ont été corrigés et sont couverts par des tests.

## Coût par requête (v0.4.49)

Temps processeur d'Apache, meilleur de quatre séries de 10 000 requêtes sur un fichier statique :

| Règles | Page simple | Avec paramètres | Paramètres encodés |
|---|---|---|---|
| Aucune | 49 µs | 49 µs | 50 µs |
| 8G seul | 102 µs | 115 µs | 126 µs |
| Par défaut, sans `sg_injections` | 155 µs | 174 µs | 181 µs |
| Par défaut | 197 µs | 321 µs | 265 µs |

Soit 0,15 à 0,27 ms ajoutées, à comparer aux 50 à 300 ms d'une page PHP. Derrière Nginx, les fichiers statiques ne passent pas par Apache et ne coûtent rien.

Mémoire : environ 0,4 Mo par hôte virtuel protégé, partagée entre les processus Apache. `configtest` : 0,5 à 0,75 s pour 200 hôtes protégés.
