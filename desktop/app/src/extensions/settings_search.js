// The Settings search box: which settings a query leaves visible. Pure text
// logic with no page in it, so `settings_search.test.js` runs it under node.
//
// Matching ignores case and accents, and treats Turkish dotted and dotless i
// as one letter: "İSTANBUL", "istanbul" and "ıstanbul" are the same word, and
// so are "çalış" and "calis". It does not depend on the locale the browser
// runs in. Every word of the query has to appear somewhere in the text.
const SettingsSearch = (() => {
  const fold = (text) => String(text ?? '')
    .replace(/[İIıi̇]/g, 'i')
    .normalize('NFD')
    .replace(/\p{M}+/gu, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();

  const words = (query) => fold(query).split(' ').filter(Boolean);

  // Whether `text` has all the words of `query`. An empty query matches all.
  const matches = (query, text) => {
    const wanted = words(query);
    if (!wanted.length) return true;
    const haystack = fold(text);
    return wanted.every((word) => haystack.includes(word));
  };

  // For rows given as `{ text, title, follows }`, in page order: which are
  // shown. A row whose section title matches the query shows with its whole
  // section. A row that `follows` the one before it (the inputs under a
  // list, say) is also shown whenever that one is.
  const visible = (query, rows) => {
    const shown = [];
    rows.forEach((row, index) => {
      const own = matches(query, `${row.text ?? ''} ${row.title ?? ''}`);
      shown.push(own || Boolean(row.follows && index > 0 && shown[index - 1]));
    });
    return shown;
  };

  return { fold, matches, visible };
})();
if (typeof module !== 'undefined') module.exports = SettingsSearch;
