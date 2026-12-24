#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
# Régénère la configuration des domaines protégés après une mise à jour, réglages conservés (« v-smallguard8g reapply »).
#   sudo bash reapply-all.sh            domaines « à réenregistrer »
#   sudo bash reapply-all.sh --list     liste seulement, ne change rien
#   sudo bash reapply-all.sh --all      tous les domaines protégés
set -euo pipefail
CLI="${SG8G_CLI:-/usr/local/hestia/bin/v-smallguard8g}"
[[ -x "$CLI" ]] || { echo "SmallGuard 8G n'est pas installé ($CLI)." >&2; exit 1; }
exec "$CLI" reapply "$@"
