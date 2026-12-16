// The History page, straight from Chromium's own list. Titles and addresses
// come from websites: they go in as text, and only web addresses become links.
const days = document.getElementById('days');
const empty = document.getElementById('empty');
const more = document.getElementById('more');
const search = document.getElementById('search');
const BATCH = 200;
// A pause in typing before looking anything up.
const SEARCH_DELAY = 150;
let shown = [];
// Bumped by each new search, so a slow old answer cannot replace a newer one.
let generation = 0;
let timer;

const dayName = (date) => {
  const today = new Date();
  const yesterday = new Date(today);
  yesterday.setDate(today.getDate() - 1);
  if (date.toDateString() === today.toDateString()) return 'Today';
  if (date.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return date.toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });
};

const host = (url) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

const row = (item) => {
  const node = orbit.node('div', 'row');
  const time = new Date(item.lastVisitTime).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
  const about = orbit.node('div');
  const title = item.title || item.url;
  const link = orbit.node(orbit.isWeb(item.url) ? 'a' : 'span', 'title', title);
  if (orbit.isWeb(item.url)) link.href = item.url;
  about.append(link, orbit.node('p', 'note', `${time}, ${host(item.url)}`));
  const remove = orbit.node('button', '', 'Delete');
  remove.onclick = async () => {
    await chrome.history.deleteUrl({ url: item.url });
    shown = shown.filter((other) => other !== item);
    render();
    orbit.send('history-changed');
  };
  node.append(about, remove);
  return node;
};

const render = () => {
  const groups = new Map();
  for (const item of shown) {
    const name = dayName(new Date(item.lastVisitTime));
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name).push(item);
  }
  days.replaceChildren(...[...groups].flatMap(([name, items]) => {
    const card = orbit.node('div', 'card');
    card.append(...items.map(row));
    return [orbit.node('h2', 'group', name), card];
  }));
  empty.hidden = shown.length > 0;
};

const load = async (fresh) => {
  generation += 1;
  const mine = generation;
  const oldest = shown.at(-1)?.lastVisitTime;
  const found = await chrome.history.search({
    text: search.value,
    startTime: 0,
    endTime: fresh || !oldest ? Date.now() : oldest,
    maxResults: BATCH,
  });
  if (mine !== generation) return;
  const known = new Set(fresh ? [] : shown.map((item) => item.id));
  const added = found.filter((item) => !known.has(item.id));
  shown = fresh ? added : [...shown, ...added];
  more.hidden = added.length === 0 || found.length < BATCH;
  render();
};

search.oninput = () => {
  clearTimeout(timer);
  timer = setTimeout(() => load(true), SEARCH_DELAY);
};
more.onclick = () => load(false);
load(true);
