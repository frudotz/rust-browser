"""python3 design/contrast.py > design/contrast.csv"""
import re
from pathlib import Path

def luminance(rgb):
    def linear(pair):
        c = int(pair,16)/255
        return c/12.92 if c <= 0.04045 else ((c+0.055)/1.055)**2.4
    return sum(linear(rgb[i:i+2])*w for i,w in zip((0,2,4),(0.2126,0.7152,0.0722)))

css = Path(__file__).with_name('tokens.css').read_text()
print('theme,foreground,background,contrast,min')
for theme in ('dark','light'):
    block = css.split('.'+theme+' {')[1].split('}')[0]
    colors = {k:luminance(v) for k,v in re.findall(r'--(\w+):#(\w{6})',block)}
    for fg in ('ink','muted','accent','ok','error','edge','line'):
        for bg in ('base','panel','hover'):
            light,dark = sorted((colors[fg],colors[bg]),reverse=True)
            ratio = (light+.05)/(dark+.05)
            limit = {'edge':3,'line':0}.get(fg,4.5)
            print(f'{theme},{fg},{bg},{ratio:.3f},{limit}')
            if ratio < limit:
                raise SystemExit('contrast below target')
