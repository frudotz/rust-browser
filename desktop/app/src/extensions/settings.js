// The Settings page. The browser owns the settings and checks every change;
// this shows what it sends back. Clearing data is the exception, since only an
// extension page can ask Chromium for it.
const element = (id) => document.getElementById(id);
const CHOICE_LABELS = {
  today_archive_hours: (hours) => (hours < 48 ? `${hours} hours` : `${hours / 24} days`),
  tab_sleep_minutes: (minutes) => (minutes < 120 ? `${minutes} minutes` : `${minutes / 60} hours`),
};
const TEXT_CHOICE_LABELS = {
  off: 'Off',
  moderate: 'Moderate',
  aggressive: 'Aggressive',
  continue: 'Continue where you left off',
  new: 'Open a new tab',
};
let current;

const set = (key, value) => orbit.send('set', { key, value });

const option = (value, label) => {
  const choice = orbit.node('option', '', label);
  choice.value = value;
  return choice;
};

// Leaves a field alone while it is being typed in.
const fill = (field, value) => {
  if (document.activeElement !== field) field.value = value;
};

const showEngines = (settings, engines) => {
  const custom = settings.custom_engine_template;
  const names = engines.map(({ id, name }) => option(id, name));
  if (custom) names.push(option('custom', settings.custom_engine_name || 'Custom'));
  element('engine').replaceChildren(...names);
  element('engine').value = settings.search_engine;
  fill(element('custom-name'), settings.custom_engine_name);
  fill(element('custom-template'), custom);
};

const showKeywords = ({ keywords }) => {
  element('keywords').replaceChildren(...keywords.map((keyword, index) => {
    const row = orbit.node('p', 'note', `${keyword.keyword}: ${keyword.name} `);
    const remove = orbit.node('button', '', 'Remove');
    remove.onclick = () => set('keywords', keywords.filter((_, other) => other !== index));
    row.append(remove);
    return row;
  }));
};

// Links from other apps: which site opens in which space.
const showRoutes = ({ link_routes: routes }, spaces) => {
  const names = new Map(spaces.map(({ id, name }) => [id, name || 'Untitled']));
  element('routes').replaceChildren(...routes.map((route, index) => {
    const space = names.get(route.space) ?? 'a space that is gone';
    const row = orbit.node('p', 'note', `${route.site}: ${space} `);
    const remove = orbit.node('button', '', 'Remove');
    remove.onclick = () => set('link_routes', routes.filter((_, other) => other !== index));
    row.append(remove);
    return row;
  }));
  const select = element('route-space');
  const chosen = select.value;
  select.replaceChildren(...spaces.map(({ id }) => option(id, names.get(id))));
  if (names.has(Number(chosen))) select.value = chosen;
};

const showChoices = (settings, choices) => {
  for (const select of document.querySelectorAll('[data-choice]')) {
    const key = select.dataset.choice;
    const list = [option('', 'Never')];
    for (const value of choices[key]) list.push(option(value, CHOICE_LABELS[key](value)));
    select.replaceChildren(...list);
    select.value = settings[key] ?? '';
  }
};

const showTextChoices = (settings, choices) => {
  for (const select of document.querySelectorAll('[data-text-choice]')) {
    const key = select.dataset.textChoice;
    select.replaceChildren(...choices[key].map((value) => option(value, TEXT_CHOICE_LABELS[value] ?? value)));
    select.value = settings[key];
  }
};

// The app's icon: one button for each, the chosen one marked.
const showIcons = ({ app_icon: chosen }, icons) => {
  element('app-icons').replaceChildren(...icons.map(({ id, name, file }) => {
    const button = orbit.node('button');
    button.setAttribute('role', 'radio');
    button.setAttribute('aria-checked', String(id === chosen));
    const picture = orbit.node('img');
    picture.src = file;
    picture.alt = '';
    button.append(picture, orbit.node('span', '', name));
    button.onclick = () => set('app_icon', id);
    return button;
  }));
};

// The theme: one button for each, with swatches of its colors. The page
// wears the chosen one at once; System leaves it to the system's own look.
const THEME_VARS = ['color-scheme', '--page', '--card', '--text', '--dim', '--stroke', '--hover', '--accent', '--on-accent', '--danger'];
const showThemes = ({ theme: chosen }, themes) => {
  const root = document.documentElement;
  const wearing = themes.find(({ id }) => id === chosen);
  for (const name of THEME_VARS) {
    if (wearing?.vars) root.style.setProperty(name, wearing.vars[name]);
    else root.style.removeProperty(name);
  }
  element('themes').replaceChildren(...themes.map(({ id, name, swatch }) => {
    const button = orbit.node('button');
    button.setAttribute('role', 'radio');
    button.setAttribute('aria-checked', String(id === chosen));
    const colors = orbit.node('span', 'swatch');
    for (const color of swatch) {
      const part = orbit.node('i');
      part.style.background = color;
      colors.append(part);
    }
    button.append(colors, orbit.node('span', '', name));
    button.onclick = () => set('theme', id);
    return button;
  }));
};

// The layout: one button each, with a little drawing of where the tabs go.
// Applied at once, in every window.
const showLayouts = ({ layout: chosen }, layouts) => {
  element('layouts').replaceChildren(...layouts.map(({ id, name }) => {
    const button = orbit.node('button');
    button.setAttribute('role', 'radio');
    button.setAttribute('aria-checked', String(id === chosen));
    const drawing = orbit.node('span', `swatch layout-${id}`);
    drawing.append(orbit.node('i', 'tabs'), orbit.node('i', 'page'));
    button.append(drawing, orbit.node('span', '', name));
    button.onclick = () => set('layout', id);
    return button;
  }));
};

const showSites = (sites) => {
  element('sites-section').hidden = sites.length === 0;
  element('sites').replaceChildren(...sites.map(({ host, kind, permission, allowed }) => {
    const row = orbit.node('div', 'row');
    const about = orbit.node('div', '', host);
    about.append(orbit.node('p', 'note', `${permission}: ${allowed ? 'allowed' : 'blocked'}`));
    const forget = orbit.node('button', '', 'Forget');
    forget.onclick = () => orbit.send('site-forget', { host, kind });
    row.append(about, forget);
    return row;
  }));
};

// Agents: how to connect one, and which spaces they may use.
const AGENT_LEVELS = [['none', 'No access'], ['ask', 'Ask first'], ['allowed', 'Allowed']];
// How to tell an agent of it, given where `orbit` is. It is the same program
// for all of them, an MCP server run with the one word `mcp`. The config is
// the form nearly every agent reads; two have a command that writes it.
const AGENT_SETUPS = {
  config: {
    how: 'The standard form: Cursor, Claude Desktop, VS Code, Windsurf and most other agents take this in their MCP settings or config file. If there are servers there already, add orbit beside them.',
    text: (tool) => `{
  "mcpServers": {
    "orbit": {
      "command": ${JSON.stringify(tool)},
      "args": ["mcp"]
    }
  }
}`,
  },
  claude: {
    how: 'Run this once in Terminal.',
    text: (tool) => `claude mcp add orbit -- "${tool}" mcp`,
  },
  codex: {
    how: 'Run this once in Terminal.',
    text: (tool) => `codex mcp add orbit -- "${tool}" mcp`,
  },
};
let agentTool;
const showAgentSetup = () => {
  const setup = AGENT_SETUPS[element('agent-kind').value] ?? AGENT_SETUPS.config;
  element('agent-how').textContent = setup.how;
  element('agent-command').textContent = agentTool ? setup.text(agentTool) : '';
};
// The Agents tab is there only while the switch under Experimental is on.
const showAgents = ({ agents: on }, spaces, tool) => {
  agentTool = tool;
  showAgentSetup();
  showTabButton('agents', on);
  element('agent-setup').hidden = !tool;
  element('agent-spaces').replaceChildren(...spaces.map(({ id, name, level }) => {
    const row = orbit.node('div', 'row');
    const select = orbit.node('select');
    select.setAttribute('aria-label', `What agents may do in ${name || 'Untitled'}`);
    select.replaceChildren(...AGENT_LEVELS.map(([value, label]) => option(value, label)));
    select.value = level;
    select.onchange = () => orbit.send('agent-access', { space: id, level: select.value });
    row.append(orbit.node('div', '', name || 'Untitled'), select);
    return row;
  }));
};

orbit.listen(({ settings, choices, defaultBrowser, openAtLogin, savesPasswords, usageCounts, error, sites, spaces, agentSpaces, agentTool: tool }) => {
  // Word of the spaces alone: one was added, renamed or removed.
  if (!settings && spaces) {
    if (current) showRoutes(current, spaces);
    return;
  }
  const message = element('error');
  message.hidden = !error;
  message.textContent = error ?? '';
  if (!settings) return;
  current = settings;
  showEngines(settings, choices.engines);
  showKeywords(settings);
  showRoutes(settings, spaces ?? []);
  showChoices(settings, choices);
  showThemes(settings, choices.themes);
  showTextChoices(settings, choices);
  showLayouts(settings, choices.layouts ?? []);
  showIcons(settings, choices.app_icons);
  showSites(sites ?? []);
  showAgents(settings, agentSpaces ?? [], tool);
  for (const toggle of document.querySelectorAll('[data-setting]')) {
    toggle.checked = settings[toggle.dataset.setting];
  }
  fill(element('languages'), settings.languages.join(', '));
  element('downloads-dir').textContent = settings.downloads_dir ?? '~/Downloads';
  element('default-note').textContent = defaultBrowser
    ? '{{short_name}} is your default browser.'
    : 'Links from other apps open somewhere else.';
  element('default-browser').disabled = defaultBrowser;
  element('passwords-row').hidden = !savesPasswords;
  // Only an official release can send them; elsewhere there is nothing to turn on.
  element('usage-row').hidden = !usageCounts;
  // Asked of macOS each time, since System Settings can change it too.
  element('open-at-login').checked = openAtLogin;
  // What was listed anew may or may not match what is typed.
  if (searching()) applySearch();
});

for (const toggle of document.querySelectorAll('[data-setting]')) {
  toggle.onchange = () => set(toggle.dataset.setting, toggle.checked);
}
for (const select of document.querySelectorAll('[data-choice]')) {
  select.onchange = () => set(select.dataset.choice, select.value ? Number(select.value) : null);
}
for (const select of document.querySelectorAll('[data-text-choice]')) {
  select.onchange = () => set(select.dataset.textChoice, select.value);
}
element('engine').onchange = () => set('search_engine', element('engine').value);
element('custom-save').onclick = () => set('custom_engine', {
  name: element('custom-name').value,
  template: element('custom-template').value,
});
element('keyword-add').onclick = () => {
  const added = {
    keyword: element('keyword-word').value,
    name: element('keyword-name').value,
    template: element('keyword-template').value,
  };
  set('keywords', [...current.keywords, added]);
  for (const id of ['keyword-word', 'keyword-name', 'keyword-template']) element(id).value = '';
};
element('route-add').onclick = () => {
  const added = { site: element('route-site').value, space: Number(element('route-space').value) };
  set('link_routes', [...current.link_routes, added]);
  element('route-site').value = '';
};
element('languages').onchange = () => {
  const tags = element('languages').value.split(',').map((tag) => tag.trim());
  set('languages', tags.filter(Boolean));
};
element('open-at-login').onchange = () => {
  orbit.send('open-at-login', { on: element('open-at-login').checked });
};
element('agent-kind').onchange = showAgentSetup;
element('agent-copy').onclick = async () => {
  await navigator.clipboard.writeText(element('agent-command').textContent);
  element('agent-copy').textContent = 'Copied';
  setTimeout(() => { element('agent-copy').textContent = 'Copy'; }, 1500);
};
element('default-browser').onclick = () => orbit.send('default-browser');
element('downloads-pick').onclick = () => orbit.send('pick-downloads');
element('passwords').onclick = () => orbit.send('passwords');
element('export').onclick = () => orbit.send('export');
element('import').onclick = () => orbit.send('import');

const whatToClear = () => {
  const on = (name) => document.querySelector(`[data-clear="${name}"]`).checked;
  const site = on('site');
  return {
    history: on('history'),
    downloads: on('history'),
    cookies: on('cookies'),
    cache: on('cache'),
    cacheStorage: site,
    fileSystems: site,
    indexedDB: site,
    localStorage: site,
    serviceWorkers: site,
    webSQL: site,
  };
};

orbit.confirmed(element('clear'), 'Really clear?', async () => {
  const hours = Number(element('clear-range').value);
  const since = hours ? Date.now() - hours * 3600000 : 0;
  const note = element('clear-note');
  try {
    await chrome.browsingData.remove({ since }, whatToClear());
    note.textContent = 'Cleared from the Main profile.';
    if (whatToClear().history) orbit.send('history-cleared', { hours });
    orbit.send('history-changed');
  } catch (error) {
    note.textContent = `Could not clear: ${error.message}`;
  }
});

element('extensions').onclick = () => orbit.send('extensions');
element('notices').onclick = () => orbit.send('notices', { which: 'third-party' });
element('credits').onclick = () => orbit.send('notices', { which: 'chromium' });

// The sections down the side: one pane shows at a time, and the address keeps
// which, so a reload comes back to it. A section that is hidden, such as
// Agents while agents are off, can't be the one.
const tabs = [...document.querySelectorAll('.tabs [data-tab]')];
const shownTabs = () => tabs.filter((tab) => !tab.hidden);
// Addresses from before the sections were rearranged.
const OLD_TABS = {
  general: 'appearance', tabs: 'performance', links: 'system', data: 'privacy', experimental: 'system',
};
// The section the address asked for, while it is still hidden: the settings
// that show it are on their way.
let wantedTab = location.hash.slice(1);
wantedTab = OLD_TABS[wantedTab] ?? wantedTab;
const panes = () => [...document.querySelectorAll('.pane')];
const showTab = (name, remember = true) => {
  const tab = shownTabs().find((each) => each.dataset.tab === name) ?? tabs[0];
  for (const each of tabs) {
    const chosen = each === tab;
    each.setAttribute('aria-selected', String(chosen));
    each.tabIndex = chosen ? 0 : -1;
    element(`pane-${each.dataset.tab}`).hidden = !chosen;
  }
  document.querySelector('.panes').scrollTop = 0;
  if (remember) history.replaceState(null, '', `#${tab.dataset.tab}`);
};
// Shows or hides a section's button. Agents, hidden while it is showing,
// gives way to System and advanced, where its switch is. The address's
// section is shown once, when the first settings come.
function showTabButton(name, shown) {
  const tab = element(`tab-${name}`);
  const wasShown = !tab.hidden;
  tab.hidden = !shown;
  if (shown && wantedTab === name) {
    showTab(name, false);
  } else if (!shown && wasShown && tab.getAttribute('aria-selected') === 'true') {
    showTab('system');
  }
  wantedTab = null;
  if (searching()) applySearch();
}

// The search box. With words in it, every section shows at once and only the
// settings that match stay; without, one section shows as before.
const searchBox = element('search');
const searching = () => SettingsSearch.fold(searchBox.value) !== '';
const rowsOf = (pane) => [...pane.querySelectorAll('.row')];
const textOf = (row) => [
  row.textContent,
  row.dataset.keywords ?? '',
  ...[...row.querySelectorAll('[aria-label],[placeholder]')]
    .map((field) => `${field.getAttribute('aria-label') ?? ''} ${field.getAttribute('placeholder') ?? ''}`),
].join(' ');
function applySearch() {
  const query = searchBox.value;
  const on = searching();
  document.body.classList.toggle('searching', on);
  let total = 0;
  const available = new Set(shownTabs());
  for (const pane of panes()) {
    const tab = element(`tab-${pane.id.slice(5)}`);
    const rows = rowsOf(pane);
    const shown = SettingsSearch.visible(query, rows.map((row) => ({
      text: textOf(row),
      title: pane.dataset.title,
      follows: row.hasAttribute('data-follows'),
    })));
    // A row the page itself keeps hidden (no saved passwords, say) stays so.
    const hits = rows.filter((row, index) => {
      row.classList.toggle('filtered-out', !shown[index]);
      return shown[index] && !row.hidden;
    }).length;
    total += available.has(tab) ? hits : 0;
    for (const card of pane.querySelectorAll('.card')) {
      const mine = rowsOf(card);
      const empty = mine.length > 0 && mine.every((row) => row.classList.contains('filtered-out'));
      card.classList.toggle('filtered-out', empty);
    }
    // A group's heading goes when the cards under it do.
    for (const heading of pane.querySelectorAll('h2.group')) {
      const next = heading.nextElementSibling;
      heading.classList.toggle('filtered-out', Boolean(next?.classList.contains('filtered-out')));
    }
    tab.classList.toggle('no-match', on && hits === 0);
    if (on) pane.hidden = !available.has(tab) || hits === 0;
  }
  if (!on) {
    const chosen = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true') ?? tabs[0];
    for (const tab of tabs) element(`pane-${tab.dataset.tab}`).hidden = tab !== chosen;
  }
  element('no-results').hidden = !on || total > 0;
  element('search-status').textContent = on ? (total ? `${total} settings found` : 'No settings found') : '';
}
searchBox.oninput = applySearch;
searchBox.onkeydown = (event) => {
  if (event.key === 'Escape' && searchBox.value) {
    searchBox.value = '';
    applySearch();
    event.stopPropagation();
  }
};

tabs.forEach((tab) => {
  tab.onclick = () => {
    wantedTab = null;
    // Choosing a section ends the search, and shows that section.
    searchBox.value = '';
    showTab(tab.dataset.tab);
    applySearch();
  };
  tab.onkeydown = (event) => {
    const shown = shownTabs();
    const here = shown.indexOf(tab);
    const target = {
      ArrowDown: shown[(here + 1) % shown.length],
      ArrowUp: shown[(here - 1 + shown.length) % shown.length],
      Home: shown[0],
      End: shown[shown.length - 1],
    }[event.key];
    if (!target) return;
    event.preventDefault();
    wantedTab = null;
    searchBox.value = '';
    showTab(target.dataset.tab);
    applySearch();
    target.focus();
  };
});
showTab(wantedTab, false);

orbit.send('load');
