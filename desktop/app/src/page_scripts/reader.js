// Finds the article in a page, the way Readability does, and sends it to the
// browser as plain data rather than markup: reader.js builds its own nodes
// from a short list of kinds. This runs in the page, whose scripts can change
// everything it sees, so what it sends is checked again in reader.rs.
(() => {
  const NOISE = /comment|sidebar|footer|masthead|menu|share|social|promo|advert|sponsor|cookie|banner|related|subscribe|newsletter|popup|modal|breadcrumb/i;
  const LIKELY = /article|body|content|main|post|entry|story|text|prose/i;
  const SKIPPED = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'IFRAME', 'FORM', 'NAV', 'ASIDE', 'FOOTER', 'BUTTON', 'SVG', 'CANVAS', 'INPUT', 'SELECT', 'TEXTAREA', 'OBJECT', 'EMBED', 'TEMPLATE']);
  const HEADINGS = { H1: 'h2', H2: 'h2', H3: 'h3', H4: 'h3', H5: 'h4', H6: 'h4' };
  const SHORTEST_PARAGRAPH = 25;
  // How close to the best candidate a sibling has to come to be part of it.
  const SIBLING_SHARE = 0.2;
  const SMALLEST_IMAGE = 64;
  const PIECE = 16000;
  const NONCE = 'ORBIT_READER_NONCE';

  const label = (node) => `${node.id} ${typeof node.className === 'string' ? node.className : ''}`;
  const isNoise = (node) => {
    const name = label(node);
    return NOISE.test(name) && !LIKELY.test(name);
  };
  const isHidden = (node) => {
    const style = getComputedStyle(node);
    return style.display === 'none' || style.visibility === 'hidden';
  };
  const insideNoise = (node) => {
    for (let at = node; at && at !== document.body; at = at.parentElement) {
      if (SKIPPED.has(at.tagName.toUpperCase()) || isNoise(at) || isHidden(at)) return true;
    }
    return false;
  };
  const linkDensity = (node) => {
    const total = node.textContent.length || 1;
    let linked = 0;
    for (const link of node.querySelectorAll('a')) linked += link.textContent.length;
    return linked / total;
  };

  const findArticle = () => {
    const scores = new Map();
    const add = (node, amount) => {
      if (!node || node === document.documentElement) return;
      const start = LIKELY.test(label(node)) ? 25 : 0;
      scores.set(node, (scores.get(node) ?? start) + amount);
    };
    for (const paragraph of document.body.querySelectorAll('p, pre, blockquote, td')) {
      const text = paragraph.textContent.trim();
      if (text.length < SHORTEST_PARAGRAPH || insideNoise(paragraph)) continue;
      const score = 1 + text.split(',').length + Math.min(text.length / 100, 3);
      add(paragraph.parentElement, score);
      add(paragraph.parentElement?.parentElement, score / 2);
      add(paragraph.parentElement?.parentElement?.parentElement, score / 3);
    }
    let best = null;
    let bestScore = 0;
    for (const [node, score] of scores) {
      const adjusted = score * (1 - linkDensity(node));
      scores.set(node, adjusted);
      if (adjusted > bestScore) {
        best = node;
        bestScore = adjusted;
      }
    }
    if (!best) return [];
    // An article split across siblings stays in one piece.
    const kept = [];
    for (const sibling of best.parentElement?.children ?? [best]) {
      if (sibling === best || (scores.get(sibling) ?? 0) >= bestScore * SIBLING_SHARE) {
        kept.push(sibling);
      }
    }
    return kept;
  };

  const absolute = (address) => {
    try {
      return new URL(address, document.baseURI).href;
    } catch {
      return '';
    }
  };

  const inline = (node, style, runs) => {
    for (const child of node.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        const text = child.textContent.replace(/\s+/g, ' ');
        if (text) runs.push({ ...style, t: text });
      } else if (child.nodeType === Node.ELEMENT_NODE && !SKIPPED.has(child.tagName.toUpperCase()) && !isHidden(child)) {
        const next = { ...style };
        if (child.tagName === 'BR') runs.push({ t: '\n' });
        else if (child.tagName === 'A' && child.href) next.h = child.href;
        else if (child.tagName === 'B' || child.tagName === 'STRONG') next.b = true;
        else if (child.tagName === 'I' || child.tagName === 'EM') next.i = true;
        else if (child.tagName === 'CODE') next.c = true;
        inline(child, next, runs);
      }
    }
    return runs;
  };

  const image = (node) => {
    const source = absolute(node.currentSrc || node.src);
    const small = node.naturalWidth > 0 && node.naturalWidth < SMALLEST_IMAGE;
    return source && !small ? { k: 'img', src: source, alt: node.alt ?? '' } : null;
  };

  const hasBlocks = (node) =>
    node.querySelector('p, div, ul, ol, pre, blockquote, table, section, article, figure, h1, h2, h3, h4, h5, h6') !== null;

  const blocks = (node, found) => {
    for (const child of node.children) {
      const tag = child.tagName;
      if (SKIPPED.has(tag) || isNoise(child) || isHidden(child)) continue;
      if (HEADINGS[tag]) found.push({ k: HEADINGS[tag], c: inline(child, {}, []) });
      else if (tag === 'P') {
        for (const picture of child.querySelectorAll('img')) {
          const block = image(picture);
          if (block) found.push(block);
        }
        found.push({ k: 'p', c: inline(child, {}, []) });
      } else if (tag === 'IMG') {
        const block = image(child);
        if (block) found.push(block);
      } else if (tag === 'PRE') found.push({ k: 'pre', t: child.textContent });
      else if (tag === 'BLOCKQUOTE') found.push({ k: 'quote', c: inline(child, {}, []) });
      else if (tag === 'UL' || tag === 'OL') {
        const items = [...child.children].filter((item) => item.tagName === 'LI');
        found.push({ k: tag.toLowerCase(), items: items.map((item) => inline(item, {}, [])) });
      } else if (hasBlocks(child)) blocks(child, found);
      else if (child.textContent.trim()) found.push({ k: 'p', c: inline(child, {}, []) });
      else {
        const picture = child.querySelector('img');
        const block = picture && image(picture);
        if (block) found.push(block);
      }
    }
    return found;
  };

  const meta = (selector) => document.querySelector(selector)?.content ?? '';
  const article = {
    title: meta('meta[property="og:title"]') || document.title,
    byline: meta('meta[name="author"]'),
    site: meta('meta[property="og:site_name"]'),
    blocks: findArticle().flatMap((node) => blocks(node, [])),
  };

  // In pieces, because a console line is not meant to hold a whole article.
  // Plain ASCII first, so a cut cannot land inside a character.
  const text = JSON.stringify(article).replace(
    /[\u0080-\uffff]/g,
    (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
  const pieces = Math.max(1, Math.ceil(text.length / PIECE));
  for (let index = 0; index < pieces; index += 1) {
    const piece = text.slice(index * PIECE, (index + 1) * PIECE);
    console.debug(`gpui-cef:message:orbit-reader:${NONCE}:${index}:${pieces}:${piece}`);
  }
})();
