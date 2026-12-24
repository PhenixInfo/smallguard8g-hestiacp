#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
# Suppression du module SmallGuard 8G uniquement, sans toucher aux autres plugins.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Root nécessaire.' >&2; exit 1; }
APP=/usr/local/lib/smallguard8g
MARKER="$APP/.smallguard8g-installed"
[[ -f "$MARKER" && ! -L "$MARKER" ]] || { echo 'Installation SmallGuard 8G non identifiée.' >&2; exit 1; }
BRIDGE=/usr/local/hestia/bin/v-smallguard8g
if [[ -x "$BRIDGE" ]]; then
    # Vérifie l'inventaire avant toute suppression : aucune désinstallation partielle silencieuse.
    domain_json="$("$BRIDGE" domains)"
    active_domains="$(printf '%s' "$domain_json" | python3 -I -c 'import json,sys; [print(x["user"], x["domain"], sep="\t") for x in json.load(sys.stdin) if x.get("active") or x.get("half_config")]')"
    while IFS=$'\t' read -r owner domain; do
        [[ -n "$owner" && -n "$domain" ]] || continue
        "$BRIDGE" disable "$owner" "$domain"
    done <<< "$active_domains"
fi
rm -f -- /usr/local/hestia/web/js/custom_scripts/smallguard8g.php
rm -f -- /usr/local/hestia/web/plugins/smallguard8g/{index.php,view.php,autoban.php,info.php,bans.php,kpis.php,style.css,menu.js,ui.js}
rmdir /usr/local/hestia/web/plugins/smallguard8g 2>/dev/null || true
rm -f -- "$BRIDGE" "$MARKER" "$APP/sg8g.py" "$APP/8g.rules" "$APP/VERSION"
rmdir "$APP" 2>/dev/null || true
rm -rf -- /run/smallguard8g
# Apache n'a plus besoin d'être rechargé chaque nuit après désinstallation.
# Ne supprime pas une configuration logrotate remplacée par un tiers.
ROTATE=/etc/logrotate.d/smallguard8g
if [[ -f "$ROTATE" && ! -L "$ROTATE" ]] && grep -q '^/var/log/smallguard8g/blocked.log {' "$ROTATE"; then
    rm -f -- "$ROTATE"
fi
printf 'SmallGuard 8G désinstallé. Journaux conservés dans /var/log/smallguard8g/.\n'
