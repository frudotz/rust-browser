from pathlib import Path
from urllib.parse import unquote
import re,hashlib,json,csv
root=Path('docs/research')
assert hashlib.sha256(Path('MASTER_BRIEF.md').read_bytes()).hexdigest()=='3e6d22fa8b4a5c678f41de796bacd066ad9960e746beda17d25960970f375b57'
assert all(len(list(root.glob(f'{i:02}-*.md')))==1 for i in range(16))
assert len(list((root/'adr').glob('*.md')))==5
# Only these three links predate clean checkouts without the private vault.
home = '../../knowledge/00%20-%20Home/Home.md'
private_links = {
    (root/'00-executive-summary.md', home),
    (root/'evidence-index.md', home),
    (root/'evidence-index.md', '../../knowledge/08%20-%20Task%20Management/Tasks.md'),
} if not Path('knowledge').exists() else set()
vault={p.stem for p in Path('knowledge').rglob('*.md')}
for p in [*root.rglob('*.md'),*Path('knowledge').rglob('*.md'),Path('poc/api/README.md')]:
    text=p.read_text()
    for url in re.findall(r'\]\(([^)]+)\)',text):
        if not url.startswith(('http:', 'https:', '#')):
            target = p.parent / unquote(url.split('#')[0])
            if (p, url) in private_links:
                private_links.remove((p, url))
                continue
            assert target.exists(),(p,url)
    if p.stem in vault:
        for name in re.findall(r'\[\[([^\]]+)\]\]',text):
            assert name in vault,(p,name)
rows=list(csv.DictReader(open('benchmarks/summary.csv')))
assert len(rows)==54 and all(r['reps']=='5' for r in rows)
assert all(float(r['contrast'])>=float(r['min']) for r in csv.DictReader(open('design/contrast.csv')))
for study in ('restore','hibernate'):
    h=list(map(json.loads,open(f'benchmarks/raw/{study}.jsonl')))
    assert len(h)==5 and all(x['equal'] for x in h)
    if study=='restore':assert sum(x['lost'] for x in h)==95
assert all(len(c['samples'])==5 and all(i['ok'] for i in c['samples']) for c in json.load(open('poc/api/raw.json'))['cases'].values())
assert len(json.load(open('poc/api/tokens.json'))['runs'])==5
print('OK: contract, deliverables, links, wikilinks, sample counts, contrast and PoC results')
