// Managed by SmallGuard HestiaCP - entrée de menu commune aux extensions.
// SPDX-License-Identifier: GPL-3.0-or-later — SmallGuard 8G pour HestiaCP, Phenix Info
(() => {
  'use strict';
  const id = 'smallguard8g';
  const href = '/plugins/smallguard8g/';

  function installMenu() {
    const header = document.querySelector('.app-header .top-bar-right');
    if (!header) return;

    // Réutilise le menu Plugins existant, notamment celui de Hestia De-Noise.
    let menu = document.getElementById('hestia-addons-menu');
    let list = menu?.querySelector('#hestia-addons-list');
    if (!menu) {
      menu = document.createElement('nav');
      menu.id = 'hestia-addons-menu';
      menu.dataset.hestiaAddonsFocusSafe = '1';
      menu.setAttribute('aria-label', 'Extensions HestiaCP');

      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'top-bar-menu-link';
      button.textContent = 'Plugins';
      button.setAttribute('aria-expanded', 'false');
      button.setAttribute('aria-controls', 'hestia-addons-list');

      list = document.createElement('ul');
      list.id = 'hestia-addons-list';
      list.hidden = true;

      menu.append(button, list);
      header.prepend(menu);
      const style = document.createElement('style');
      style.textContent = `
        #hestia-addons-menu { position:relative; display:flex; }
        #hestia-addons-menu > button { height:100%; white-space:nowrap; }
        #hestia-addons-list { position:absolute; top:100%; right:0; z-index:50;
          list-style:none; padding:6px; margin:0; width:210px;
          background:var(--color-background,#fff);
          border:1px solid var(--alert-border-color,#ddd);
          box-shadow:0 5px 18px #0004; }
        #hestia-addons-list[hidden] { display:none !important; }
        #hestia-addons-list a { display:block; padding:10px 14px;
          color:var(--color-text,#333); text-decoration:none; }
        #hestia-addons-list a:hover, #hestia-addons-list a:focus-visible {
          background:var(--top-bar-background,#f3f3f3); }
      `;
      document.head.append(style);

      const close = () => { list.hidden = true; button.setAttribute('aria-expanded', 'false'); };
      const open = () => { list.hidden = false; button.setAttribute('aria-expanded', 'true'); };
      button.addEventListener('click', () => list.hidden ? open() : close());
      button.addEventListener('keydown', (event) => {
        if (event.key === 'ArrowDown') {
          event.preventDefault();
          open();
          list.querySelector('a')?.focus();
        }
      });
      menu.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') { close(); button.focus(); }
      });
      document.addEventListener('click', (event) => {
        if (!menu.contains(event.target)) close();
      });
      menu.addEventListener('focusout', (event) => {
        if (event.relatedTarget && !menu.contains(event.relatedTarget)) close();
      });
    }

    // Le menu peut être créé par une extension tierce : jamais écraser ses éléments.
    if (!list || list.querySelector('[data-hestia-addon="smallguard8g"]')) return;
    const li = document.createElement('li');
    const link = document.createElement('a');
    link.dataset.hestiaAddon = id;
    link.href = href;
    link.textContent = 'SmallGuard 8G';
    if (location.pathname.startsWith(href)) link.setAttribute('aria-current', 'page');
    li.append(link);
    list.append(li);
  }

  // Raccourcis « SmallGuard » des pages Web de HestiaCP : liste des domaines et édition d'un domaine.
  // L'état vient du crochet PHP (#sg8g-states) ; sans lui, le lien reste disponible sans couleur.
  const STATES = {
    ok: ['Protégé', 'fa-shield-halved icon-green'],
    pending: ['À réenregistrer', 'fa-shield-halved icon-orange'],
    off: ['Non protégé', 'fa-shield icon-dim'],
  };
  const DOMAIN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;

  function readStates() {
    try {
      const raw = document.getElementById('sg8g-states')?.textContent || '{}';
      const value = JSON.parse(raw);
      return value && typeof value === 'object' ? value : {};
    } catch {
      return {};
    }
  }

  function shortcut(domain, states) {
    const [label, icon] = STATES[states[domain]] || ['', 'fa-shield-halved icon-dim'];
    const link = document.createElement('a');
    link.href = href + '?' + new URLSearchParams({ domain, tab: 'protection' }).toString();
    link.title = 'SmallGuard' + (label ? ' : ' + label : '');
    const i = document.createElement('i');
    i.className = 'fas ' + icon;
    i.setAttribute('aria-hidden', 'true');
    link.append(i);
    return link;
  }

  function installShortcuts() {
    const path = location.pathname;
    if (path !== '/list/web/' && path !== '/edit/web/') return;
    const states = readStates();
    if (path === '/list/web/') {
      document.querySelectorAll('.js-unit[data-sort-name]').forEach((row) => {
        const domain = row.dataset.sortName || '';
        const actions = row.querySelector('.units-table-row-actions');
        if (!DOMAIN.test(domain) || !actions || actions.querySelector('[data-sg8g-shortcut]')) return;
        const li = document.createElement('li');
        li.className = 'units-table-row-action';
        li.dataset.keyAction = 'href';
        li.dataset.sg8gShortcut = '';
        const link = shortcut(domain, states);
        link.className = 'units-table-row-action-link';
        const text = document.createElement('span');
        text.className = 'u-hide-desktop';
        text.textContent = 'SmallGuard';
        link.append(text);
        li.append(link);
        // À côté de « Voir les journaux », sinon en fin de liste.
        actions.insertBefore(li, actions.querySelector('.shortcut-l'));
      });
      return;
    }
    const domain = new URLSearchParams(location.search).get('domain') || '';
    const bar = document.querySelectorAll('.toolbar .toolbar-buttons')[1];
    if (!DOMAIN.test(domain) || !bar || bar.querySelector('[data-sg8g-shortcut]')) return;
    const link = shortcut(domain, states);
    link.className = 'button button-secondary';
    link.dataset.sg8gShortcut = '';
    link.append('SmallGuard');
    bar.insertBefore(link, bar.querySelector('button[type="submit"]'));
  }

  function start() {
    installMenu();
    installShortcuts();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})();
