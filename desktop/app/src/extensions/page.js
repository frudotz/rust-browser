// What the browser's own pages share. A page shows what the browser sends it and says
// what was pressed: core.js carries both ways. Nearly everything shown started
// out on some website, so it goes in as text, through `node`, never as markup.
const orbit = (() => {
  const page = document.documentElement.dataset.page;
  const channel = new BroadcastChannel('orbit-pages');
  // How long a dangerous button waits for the second press.
  const CONFIRM_WINDOW = 3000;

  const node = (tag, className, text) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  };

  // The chosen theme, worn by every page: its variables over page.css's,
  // or none for System, which follows the system's own look.
  const THEME_VARS = ['color-scheme', '--page', '--card', '--text', '--dim', '--stroke', '--hover', '--accent', '--on-accent', '--danger'];
  const wear = (vars) => {
    const root = document.documentElement;
    for (const name of THEME_VARS) {
      if (vars && typeof vars[name] === 'string') root.style.setProperty(name, vars[name]);
      else root.style.removeProperty(name);
    }
  };
  channel.addEventListener('message', ({ data }) => {
    if (data.to === 'theme') wear(data.theme);
  });
  channel.postMessage({ page, action: 'theme-load' });

  return {
    node,
    send: (action, details) => channel.postMessage({ ...details, page, action }),
    listen: (listener) => channel.addEventListener('message', ({ data }) => {
      if (data.to === page) listener(data);
    }),
    // Runs `action` on a second press, soon after a first that only asks.
    confirmed(button, question, action) {
      const label = button.textContent;
      let timer;
      button.onclick = () => {
        if (button.classList.contains('armed')) {
          clearTimeout(timer);
          button.classList.remove('armed');
          button.textContent = label;
          action();
          return;
        }
        button.classList.add('armed');
        button.textContent = question;
        timer = setTimeout(() => {
          button.classList.remove('armed');
          button.textContent = label;
        }, CONFIRM_WINDOW);
      };
    },
    isWeb: (url) => /^https?:\/\//i.test(url),
  };
})();
