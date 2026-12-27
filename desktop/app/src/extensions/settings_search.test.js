// Run with: node settings_search.test.js
const assert = require('node:assert/strict');
const { fold, matches, visible } = require('./settings_search.js');

assert.equal(fold('  Çalışma  İçin '), 'calisma icin');
assert.equal(fold('ISPARTA'), 'isparta');
assert.equal(fold('Istanbul'), fold('İstanbul'));
assert.equal(fold('ıstanbul'), fold('ISTANBUL'));
assert.equal(fold('Ağır Şöför Ünlü'), 'agir sofor unlu');
assert.equal(fold('Café'), 'cafe');
assert.equal(fold(null), '');

assert.ok(matches('', 'anything'));
assert.ok(matches('   ', 'anything'));
assert.ok(matches('SIGN in', 'Clearing cookies signs you out. Sign in again'));
assert.ok(matches('cerez', 'Çerezleri temizle'));
assert.ok(matches('ÇEREZ', 'cerezler'));
assert.ok(matches('indirme klasoru', 'İndirme klasörü'));
assert.ok(!matches('cookie password', 'Block third-party cookies'));
assert.ok(matches('cookie third', 'Block third-party cookies'));
assert.ok(!matches('zzz', 'Block third-party cookies'));

const rows = [
  { text: 'Memory saver', title: 'Performance' },
  { text: 'Idle tabs', title: 'Performance' },
  { text: '', title: 'Performance', follows: true },
  { text: 'Block cookies', title: 'Privacy and security' },
];
assert.deepEqual(visible('', rows), [true, true, true, true]);
assert.deepEqual(visible('memory', rows), [true, false, false, false]);
// A title that matches brings its whole section.
assert.deepEqual(visible('perform', rows), [true, true, true, false]);
// A following row goes with the one it follows, in either direction.
assert.deepEqual(visible('idle', rows), [false, true, true, false]);
assert.deepEqual(visible('nothing', rows), [false, false, false, false]);
console.log('settings_search: ok');
