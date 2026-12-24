#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
# SmallGuard 8G HestiaCP - version dans app/VERSION - installation autonome Apache, sans import externe.
set -Eeuo pipefail
umask 077
[[ ${EUID} -eq 0 ]] || { echo 'Exécuter en root.' >&2; exit 1; }
SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HESTIA=/usr/local/hestia
APP=/usr/local/lib/smallguard8g
WEB="$HESTIA/web/plugins/smallguard8g"
HOOK="$HESTIA/web/js/custom_scripts/smallguard8g.php"
BRIDGE="$HESTIA/bin/v-smallguard8g"
MARKER="$APP/.smallguard8g-installed"

[[ -f "$HESTIA/web/inc/main.php" && -f "$HESTIA/web/templates/includes/js.php" ]] || { echo 'HestiaCP incompatible ou absent.' >&2; exit 1; }
[[ -x "$HESTIA/bin/v-list-web-domains" && -x /usr/sbin/apache2ctl ]] || { echo 'Apache et HestiaCP CLI requis.' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'Python 3 requis.' >&2; exit 1; }
PHP_BIN="$HESTIA/php/bin/php"
[[ -x "$PHP_BIN" ]] || PHP_BIN="$(command -v php || true)"
[[ -n "$PHP_BIN" && -x "$PHP_BIN" ]] || { echo 'PHP du panneau requis.' >&2; exit 1; }
# Contrôle de tous les fichiers de l'archive avant installation.
(cd "$SOURCE" && sha256sum -c SHA256SUMS >/dev/null) || { echo "Archive SmallGuard corrompue." >&2; exit 1; }
python3 -I -m py_compile "$SOURCE/app/sg8g.py"
for file in "$SOURCE"/panel/*.php; do "$PHP_BIN" -l "$file" >/dev/null; done
# Empêche une archive corrompue ou des règles non officielles d'être déployées.
EXPECTED=f06bd5c2b0b1a6a2c2806e9e87efa0b7c7c6df5ec47c553e7f11eb125506e704
[[ "$(sha256sum "$SOURCE/app/8g.rules" | awk '{print $1}')" == "$EXPECTED" ]] || { echo 'Intégrité des règles 8G refusée.' >&2; exit 1; }
# Sortie lue en entier avant le test : « grep -q » fermerait le tube et pipefail refuserait à tort.
APACHE_MODULES="$(/usr/sbin/apache2ctl -M 2>/dev/null || true)"
[[ "$APACHE_MODULES" == *rewrite_module* ]] || { echo 'mod_rewrite Apache requis (a2enmod rewrite).' >&2; exit 1; }
# <IfFile> (journalisation conditionnelle) demande Apache 2.4.34 ou plus récent.
APACHE_VERSION="$(/usr/sbin/apache2ctl -v 2>/dev/null | sed -n 's|^Server version: Apache/\([0-9.]*\).*|\1|p')"
printf '%s\n2.4.34\n' "$APACHE_VERSION" | sort -V -C -r 2>/dev/null || { echo "Apache 2.4.34 ou plus récent requis (trouvé : ${APACHE_VERSION:-inconnu})." >&2; exit 1; }
for dir in "$APP" "$HESTIA/web/plugins" "$WEB" "$HESTIA/web/js/custom_scripts"; do
    [[ ! -L "$dir" ]] || { echo "Lien symbolique interdit : $dir" >&2; exit 1; }
done
if [[ -e "$MARKER" && ( ! -f "$MARKER" || -L "$MARKER" ) ]]; then echo 'Marqueur invalide.' >&2; exit 1; fi
# Accepte une mise à jour des versions SmallGuard 8G identifiables ; refuse les conflits.
if [[ -f "$MARKER" ]]; then
    grep -Eq '^0\.[0-9]+\.[0-9]+$' "$MARKER" || { echo 'Marqueur SmallGuard invalide.' >&2; exit 1; }
else
    # Ne jamais écraser un fichier tiers sur une installation vierge.
    for path in "$APP/sg8g.py" "$WEB/index.php" "$HOOK" "$BRIDGE"; do
        [[ ! -e "$path" ]] || { echo "Fichier préexistant non identifié : $path" >&2; exit 1; }
    done
fi
for file in "$APP/sg8g.py" "$APP/VERSION" "$APP/8g.rules" "$WEB/index.php" "$WEB/view.php" "$WEB/style.css" "$WEB/menu.js" "$WEB/ui.js" "$WEB/autoban.php" "$WEB/info.php" "$WEB/bans.php" "$WEB/kpis.php" "$HOOK" "$BRIDGE"; do
    [[ ! -L "$file" ]] || { echo "Lien symbolique interdit : $file" >&2; exit 1; }
done
install -d -o root -g root -m 0755 "$APP" "$HESTIA/web/plugins" "$WEB" "$HESTIA/web/js/custom_scripts"
BACKUP="$(mktemp -d /root/sg8g-install-XXXXXXXX)"
chmod 0700 "$BACKUP"
declare -A PREVIOUS=()
rollback() {
    for path in "${!PREVIOUS[@]}"; do
        if [[ "${PREVIOUS[$path]}" == absent ]]; then rm -f -- "$path";
        else cp -p -- "${PREVIOUS[$path]}" "$path"; fi
    done
    echo "Installation annulée ; sauvegardes dans $BACKUP" >&2
}
trap rollback ERR
publish() {
    local from="$1" to="$2" mode="$3" tmp
    if [[ -f "$to" ]]; then
        cp -p -- "$to" "$BACKUP/$(basename "$to").$(printf '%s' "$to" | sha256sum | cut -c 1-12)"
        PREVIOUS["$to"]="$BACKUP/$(basename "$to").$(printf '%s' "$to" | sha256sum | cut -c 1-12)"
    else PREVIOUS["$to"]=absent; fi
    tmp="$(mktemp "$(dirname "$to")/.smallguard8g-XXXXXXXX")"
    install -o root -g root -m "$mode" "$from" "$tmp"
    mv -f -- "$tmp" "$to"
}
publish "$SOURCE/app/sg8g.py" "$APP/sg8g.py" 0755
publish "$SOURCE/app/VERSION" "$APP/VERSION" 0644
publish "$SOURCE/app/8g.rules" "$APP/8g.rules" 0644
publish "$SOURCE/panel/index.php" "$WEB/index.php" 0644
publish "$SOURCE/panel/view.php" "$WEB/view.php" 0644
publish "$SOURCE/panel/autoban.php" "$WEB/autoban.php" 0644
publish "$SOURCE/panel/info.php" "$WEB/info.php" 0644
publish "$SOURCE/panel/bans.php" "$WEB/bans.php" 0644
publish "$SOURCE/panel/kpis.php" "$WEB/kpis.php" 0644
publish "$SOURCE/panel/style.css" "$WEB/style.css" 0644
publish "$SOURCE/panel/menu.js" "$WEB/menu.js" 0644
publish "$SOURCE/panel/ui.js" "$WEB/ui.js" 0644
publish "$SOURCE/panel/menu.php" "$HOOK" 0644
WRAPPER="$(mktemp "$BACKUP/wrapper-XXXXXX")"
# -I : Python isolé (ni PYTHONPATH, ni site utilisateur) pour une commande exécutée en root.
# En-tête info / options / example : convention des commandes v-* de HestiaCP.
cat > "$WRAPPER" <<'EOF'
#!/bin/sh
# info: manage the SmallGuard 8G firewall of web domains
# options: COMMAND [ARGUMENTS]
#
# example: v-smallguard8g enable admin example.com
#
# This function enables, disables and inspects the SmallGuard 8G rules of a
# web domain. Run "v-smallguard8g --help" for the list of commands.
exec /usr/bin/python3 -I /usr/local/lib/smallguard8g/sg8g.py "$@"
EOF
publish "$WRAPPER" "$BRIDGE" 0755
"$BRIDGE" status >/dev/null
VERSION_FILE="$(mktemp "$BACKUP/version-XXXXXXXX")"
cp -- "$SOURCE/app/VERSION" "$VERSION_FILE"
publish "$VERSION_FILE" "$MARKER" 0600
trap - ERR
# Total réel des règles (8G + SmallGuard), lu dans le catalogue installé ; message court si indisponible.
RULES_TOTAL="$("$BRIDGE" catalogue 2>/dev/null | python3 -I -c 'import json,sys; c=json.load(sys.stdin); print("{} règles : {} signatures 8G v1.5, {} SmallGuard".format(len(c), sum(r.get("family")=="8G" for r in c), sum(r.get("family")!="8G" for r in c)))' 2>/dev/null || true)"
echo "SmallGuard 8G v$(cat "$SOURCE/app/VERSION") installé (${RULES_TOTAL:-8G v1.5 et Firewall Rules by SmallGuard})."
echo 'HestiaCP → Plugins → SmallGuard 8G'
# Mise à jour : dit combien de domaines attendent les nouvelles règles, sans rien changer.
PENDING="$("$BRIDGE" domains 2>/dev/null | python3 -I -c 'import json,sys; print(sum(bool(d.get("active") and d.get("needs_reapply")) for d in json.load(sys.stdin)))' 2>/dev/null || true)"
if [[ "${PENDING:-0}" =~ ^[1-9][0-9]*$ ]]; then
    echo "$PENDING domaine(s) à réenregistrer pour recevoir les nouvelles règles : $BRIDGE reapply"
fi
echo "Aucun domaine n'est activé ni modifié par l'installation."
echo "Sauvegardes : $BACKUP"
