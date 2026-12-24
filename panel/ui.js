// SmallGuard 8G : confort d'interface uniquement. Sans JavaScript, le formulaire reste complet.
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
(() => {
  'use strict';
  const root = document.querySelector('.sgw');
  if (!root) return;
  root.classList.add('sgw-js');
  root.querySelectorAll('[data-sgw-js-only]').forEach(el => { el.hidden = false; });

  /* ---------- Protection : avertissement avant retrait ---------- */
  const enabled = root.querySelector('[data-sgw-enabled]');
  const offWarning = root.querySelector('[data-sgw-off-warning]');
  const optionsBox = root.querySelector('[data-sgw-options]');
  function syncEnabled() {
    if (!enabled) return;
    if (offWarning) offWarning.hidden = enabled.checked || enabled.dataset.sgwWas !== '1';
    if (optionsBox) optionsBox.classList.toggle('is-off', !enabled.checked);
  }
  if (enabled) { enabled.addEventListener('change', syncEnabled); syncEnabled(); }

  /* ---------- Liste des domaines : recherche et filtres ---------- */
  const search = root.querySelector('[data-sgw-domain-search]');
  const filters = [...root.querySelectorAll('[data-sgw-filter]')];
  const domainRows = [...root.querySelectorAll('[data-sgw-state]')];
  const noMatch = root.querySelector('[data-sgw-no-match]');
  let filter = 'all';
  function syncDomains() {
    const term = search ? search.value.trim().toLowerCase() : '';
    let shown = 0;
    domainRows.forEach(li => {
      const ok = (filter === 'all' || li.dataset.sgwState === filter)
        && (!term || (li.dataset.sgwSearch || '').includes(term));
      li.hidden = !ok;
      if (ok) shown++;
    });
    if (noMatch) noMatch.hidden = shown > 0;
  }
  if (search) search.addEventListener('input', syncDomains);
  filters.forEach(btn => btn.addEventListener('click', () => {
    filter = btn.dataset.sgwFilter;
    filters.forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
    syncDomains();
  }));

  /* ---------- Éditeurs de listes : alimentent les champs texte d'origine ---------- */
  const pathRe = /^\/[A-Za-z0-9_./~+\-]{1,179}$/;
  function listLines(box) {
    return [...box.querySelectorAll('[data-sgw-items] [data-sgw-line]')].map(el => el.dataset.sgwLine);
  }
  function syncList(box) {
    const target = box.querySelector('[data-sgw-target]');
    if (target) target.value = listLines(box).join('\n');
    refreshDirty();
  }
  function removeButton(label) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sgw-icon-btn';
    btn.dataset.sgwRemove = '';
    btn.setAttribute('aria-label', label);
    const icon = document.createElement('i');
    icon.className = 'fas fa-xmark';
    icon.setAttribute('aria-hidden', 'true');
    btn.append(icon);
    return btn;
  }
  function code(text) { const c = document.createElement('code'); c.textContent = text; return c; }
  root.querySelectorAll('[data-sgw-list]').forEach(box => {
    const kind = box.dataset.sgwList;
    const items = box.querySelector('[data-sgw-items]');
    const error = box.querySelector('[data-sgw-error]');
    box.addEventListener('click', event => {
      const remove = event.target.closest('[data-sgw-remove]');
      if (remove && box.contains(remove)) {
        remove.closest('[data-sgw-line]').remove();
        syncList(box);
        return;
      }
      if (!event.target.closest('[data-sgw-add]')) return;
      const fields = [...box.querySelectorAll('[data-sgw-field]')].map(f => f.value.trim());
      const line = fields.join('|');
      if (error) error.hidden = true;
      if (kind === 'rule_exceptions') {
        const path = fields[2] || '';
        const bad = !pathRe.test(path) || path.startsWith('//') || path.includes('/../') || path.includes('/./');
        if (bad || listLines(box).length >= 24) {
          if (error) {
            error.textContent = bad ? 'Chemin exact attendu, commençant par « / », sans paramètres ni caractères encodés.' : 'Maximum 24 exceptions.';
            error.hidden = false;
          }
          return;
        }
      }
      if (!line || listLines(box).includes(line)) return;
      if (kind === 'rule_exceptions') {
        const tr = document.createElement('tr');
        tr.dataset.sgwLine = line;
        const method = document.createElement('span');
        method.className = 'sgw-method';
        method.textContent = fields[1] === '*' ? 'Toutes' : fields[1];
        [code(fields[0]), method, code(fields[2]), removeButton('Supprimer l’exception ' + fields[2])].forEach(node => {
          const td = document.createElement('td');
          td.append(node);
          tr.append(td);
        });
        items.append(tr);
        const pathInput = box.querySelector('#sgw-ex-path');
        if (pathInput) pathInput.value = '';
      } else {
        const chip = document.createElement('span');
        chip.className = 'sgw-rule-chip';
        chip.dataset.sgwLine = line;
        chip.append(code(line), removeButton('Réactiver ' + line));
        items.append(chip);
      }
      syncList(box);
    });
  });

  /* ---------- Modifications non enregistrées ---------- */
  const form = root.querySelector('[data-sgw-form]');
  const dirtyLabels = [...document.querySelectorAll('[data-sgw-dirty], [data-sgw-dirty-mirror]')];
  const savebar = root.querySelector('[data-sgw-savebar]');
  function snapshot() {
    const map = new Map();
    if (!form) return map;
    new FormData(form).forEach((value, key) => {
      if (key === 'token') return;
      const set = map.get(key) || new Set();
      String(value).split('\n').map(v => v.trim()).filter(Boolean).forEach(v => set.add(v));
      map.set(key, set);
    });
    return map;
  }
  const initial = snapshot();
  function refreshDirty() {
    if (!form) return;
    const now = snapshot();
    let n = form.hasAttribute('data-sgw-prefilled') ? 1 : 0;
    new Set([...initial.keys(), ...now.keys()]).forEach(key => {
      const a = initial.get(key) || new Set();
      const b = now.get(key) || new Set();
      a.forEach(v => { if (!b.has(v)) n++; });
      b.forEach(v => { if (!a.has(v)) n++; });
    });
    const text = n === 0 ? 'Aucune modification' : n + (n > 1 ? ' modifications non enregistrées' : ' modification non enregistrée');
    dirtyLabels.forEach(el => { el.textContent = text; });
    if (savebar) savebar.classList.toggle('is-dirty', n > 0);
  }
  if (form) {
    form.addEventListener('change', refreshDirty);
    refreshDirty();
  }

  /* ---------- Auto-Ban : étapes, copie et prérequis ---------- */
  const steps = [...root.querySelectorAll('[data-sgw-step]')];
  const panels = [...root.querySelectorAll('[data-sgw-step-panel]')];
  function showStep(index) {
    const i = Math.max(0, Math.min(panels.length - 1, index));
    panels.forEach((p, k) => { p.hidden = k !== i; });
    steps.forEach((b, k) => {
      if (k === i) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      b.classList.toggle('is-done', k < i);
    });
    panels[i].querySelectorAll('[data-sgw-step-prev]').forEach(b => { b.hidden = i === 0; });
    panels[i].querySelectorAll('[data-sgw-step-next]').forEach(b => { b.hidden = i === panels.length - 1; });
  }
  if (steps.length && panels.length) {
    steps.forEach((b, k) => b.addEventListener('click', () => showStep(k)));
    panels.forEach((p, k) => {
      p.querySelectorAll('[data-sgw-step-prev]').forEach(b => b.addEventListener('click', () => showStep(k - 1)));
      p.querySelectorAll('[data-sgw-step-next]').forEach(b => b.addEventListener('click', () => showStep(k + 1)));
    });
    showStep(0);
  }

  // Copie locale du texte affiché, sans exécution de commande.
  document.querySelectorAll('[data-sgw-ab-copy]').forEach(button => {
    const label = button.textContent.trim();
    button.addEventListener('click', async () => {
      const id = button.dataset.sgwAbCopy;
      const codeEl = document.getElementById('sgw-ab-' + id);
      if (!codeEl || !navigator.clipboard || !navigator.clipboard.writeText) {
        button.textContent = 'Sélectionner le texte';
        return;
      }
      try {
        await navigator.clipboard.writeText(codeEl.textContent);
        button.textContent = 'Copié';
        button.classList.add('is-done');
        setTimeout(() => { button.textContent = label; button.classList.remove('is-done'); }, 2000);
      } catch (error) {
        button.textContent = 'Sélectionner le texte';
      }
    });
  });

  // Prérequis : simple aide-mémoire, conservé dans ce navigateur uniquement.
  const checks = [...root.querySelectorAll('[data-sgw-check]')];
  if (checks.length) {
    const storeKey = 'sg8g-autoban-checks';
    let saved = [];
    try { saved = JSON.parse(localStorage.getItem(storeKey) || '[]'); } catch (e) { saved = []; }
    const count = root.querySelector('[data-sgw-check-count]');
    const bar = root.querySelector('[data-sgw-check-bar]');
    const syncChecks = () => {
      const done = checks.filter(c => c.checked).length;
      if (count) count.textContent = done + ' / ' + checks.length + ' vérifiés';
      if (bar) { bar.style.width = Math.round(done / checks.length * 100) + '%'; bar.classList.toggle('is-ok', done === checks.length); }
      try { localStorage.setItem(storeKey, JSON.stringify(checks.map(c => c.checked))); } catch (e) { /* stockage indisponible */ }
    };
    checks.forEach((c, k) => { c.checked = saved[k] === true; c.addEventListener('change', syncChecks); });
    syncChecks();
  }

  /* ---------- Journal : un seul panneau de détails ---------- */
  const dialog = document.getElementById('sgw-log-dialog');
  if (!dialog || typeof dialog.showModal !== 'function') return;
  const fields = {
    date: document.getElementById('sgw-log-date'),
    domain: document.getElementById('sgw-log-domain'),
    ip: document.getElementById('sgw-log-ip'),
    rule: document.getElementById('sgw-log-rule'),
    name: document.getElementById('sgw-log-name'),
    method: document.getElementById('sgw-log-method'),
    url: document.getElementById('sgw-log-url')
  };
  const matchField = document.getElementById('sgw-log-match');
  const matchNote = document.getElementById('sgw-log-match-note');
  const agentField = document.getElementById('sgw-log-agent');
  // Texte détecté surligné dans le chemin et le User-Agent ; nœuds texte uniquement (aucun HTML).
  const highlight = (node, text, needle) => {
    node.textContent = '';
    const at = needle ? text.toLowerCase().indexOf(needle.toLowerCase()) : -1;
    if (at < 0) { node.textContent = text; return; }
    const mark = document.createElement('mark');
    mark.className = 'sgw-hit';
    mark.textContent = text.slice(at, at + needle.length);
    node.append(text.slice(0, at), mark, text.slice(at + needle.length));
  };
  const exceptionLink = document.getElementById('sgw-log-exception');
  const abuseLink = document.getElementById('sgw-log-abuse');
  let trigger = null;

  document.querySelectorAll('[data-sgw-open-log]').forEach(button => {
    button.addEventListener('click', () => {
      trigger = button;
      // textContent interdit l'interprétation HTML des informations issues des requêtes.
      Object.keys(fields).forEach(key => {
        if (fields[key]) fields[key].textContent = button.dataset[key] || '—';
      });
      const state = button.dataset.matchState || 'old';
      const needle = state === 'value' ? (button.dataset.match || '') : '';
      if (matchField) {
        const notes = {
          old: 'Non enregistré : blocage antérieur à la V0.4.27.',
          none: 'Rien à citer : la règle porte sur une absence ou un refus (Host non autorisé, User-Agent vide…).'
        };
        matchField.textContent = needle || '—';
        matchField.hidden = state !== 'value';
        matchNote.textContent = notes[state] || '';
        matchNote.hidden = state === 'value';
      }
      // Surlignage là où la règle regarde : User-Agent pour les signatures de robots, sinon le chemin.
      const onAgent = /^(8G-UA-|SG-SCANNER$|SG-HEADERS$|SG-AI-)/.test(button.dataset.rule || '');
      highlight(fields.url, button.dataset.url || '—', onAgent ? '' : needle);
      if (agentField) {
        const agent = button.dataset.agent || '';
        if (agent) highlight(agentField, agent, onAgent ? needle : '');
        else agentField.textContent = state === 'old' ? 'Non enregistré' : 'Absent de la requête';
      }
      fields.date.dateTime = button.dataset.dateRaw || '';
      fields.date.title = button.dataset.dateRaw || '';
      // Le lien a été construit côté serveur après validation stricte de l'IP.
      if (abuseLink) {
        const abuseUrl = button.dataset.abuseUrl || '';
        const allowed = /^https:\/\/www\.abuseipdb\.com\/check\/[a-fA-F0-9.:%]+$/.test(abuseUrl);
        abuseLink.hidden = !allowed;
        if (allowed) abuseLink.setAttribute('href', abuseUrl);
        else abuseLink.removeAttribute('href');
      }
      const url = button.dataset.exceptionUrl || '';
      const validUrl = url.startsWith('/plugins/smallguard8g/?');
      exceptionLink.hidden = !validUrl;
      if (validUrl) exceptionLink.setAttribute('href', url);
      else exceptionLink.removeAttribute('href');
      dialog.showModal();
    });
  });
  dialog.querySelectorAll('[data-sgw-close-log]').forEach(button => {
    button.addEventListener('click', () => dialog.close());
  });
  dialog.addEventListener('click', event => {
    // Cliquer à côté du panneau le ferme, mais pas dans son contenu.
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener('close', () => {
    if (trigger && trigger.isConnected) trigger.focus();
  });
})();

// Bannissements : filtre instantané des bans en cours ; Entrée ouvre la fiche de l'IP.
(() => {
  document.querySelectorAll('[data-sgw-table-filter]').forEach(input => {
    const body = document.getElementById(input.dataset.sgwTableFilter);
    if (!body) return;
    const rows = Array.from(body.rows);
    const apply = () => {
      const needle = input.value.trim().toLowerCase();
      rows.forEach(row => { row.hidden = needle !== '' && !row.textContent.toLowerCase().includes(needle); });
    };
    input.addEventListener('input', apply);
    apply();
  });
})();

// Tableaux triables : clic sur un en-tête, croissant puis décroissant ; data-sort prioritaire sur le texte.
(() => {
  const collator = new Intl.Collator('fr', { numeric: true, sensitivity: 'base' });
  const key = (row, index) => {
    const cell = row.cells[index];
    return cell ? (cell.dataset.sort ?? cell.textContent.trim()) : '';
  };
  document.querySelectorAll('table[data-sgw-sortable]').forEach(table => {
    const body = table.tBodies[0];
    if (!body) return;
    const heads = Array.from(table.tHead ? table.tHead.rows[0].cells : []);
    heads.forEach((th, index) => {
      if (th.hasAttribute('data-sgw-nosort')) return;
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'sgw-sort';
      button.append(...th.childNodes);
      th.append(button);
      button.addEventListener('click', () => {
        const order = th.getAttribute('aria-sort') === 'descending' ? 'ascending' : 'descending';
        heads.forEach(other => other.removeAttribute('aria-sort'));
        th.setAttribute('aria-sort', order);
        const rows = Array.from(body.rows);
        const numeric = rows.every(row => key(row, index) === '' || !isNaN(Number(key(row, index))));
        rows.sort((a, b) => {
          const x = key(a, index), y = key(b, index);
          const diff = numeric ? Number(x || 0) - Number(y || 0) : collator.compare(x, y);
          return order === 'ascending' ? diff : -diff;
        });
        body.append(...rows);
      });
    });
  });
})();

// Blocs repliés : l'état ouvert est gardé pendant la session (changement de période, actualisation).
(() => {
  const store = key => 'sgw-fold-' + key;
  document.querySelectorAll('[data-sgw-open-fold]').forEach(link => link.addEventListener('click', () => {
    const fold = document.getElementById('sgw-fold-' + link.dataset.sgwOpenFold);
    if (fold) fold.open = true; // le lien d'ancre fait ensuite défiler jusqu'au bloc
  }));
  document.querySelectorAll('details[data-sgw-fold]').forEach(fold => {
    const key = store(fold.dataset.sgwFold);
    try { if (sessionStorage.getItem(key) === '1') fold.open = true; } catch (e) { /* stockage indisponible */ }
    fold.addEventListener('toggle', () => {
      try { sessionStorage.setItem(key, fold.open ? '1' : '0'); } catch (e) { /* stockage indisponible */ }
    });
  });
})();
