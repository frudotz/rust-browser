// The About page. Its two buttons ask the browser to show a notice file it
// carries in its bundle; the browser picks the file, the page only names
// which one, through `orbit.send` to `on_page_request` in pages.rs.
const $ = (id) => document.getElementById(id);

// No address for the source until it is public (`SOURCE_URL` in brand.rs).
const source = $('source-row');
if (!source.querySelector('a').getAttribute('href')) source.hidden = true;

$('notices').onclick = () => orbit.send('notices', { which: 'third-party' });
$('credits').onclick = () => orbit.send('notices', { which: 'chromium' });
