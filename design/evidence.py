"""Read public repository snapshots into a local citation index. Python 3.9+."""
import base64, json, subprocess, re, concurrent.futures
repos = {
    'zed-industries/gpui': ['Cargo.toml','crates/gpui/Cargo.toml','crates/gpui/src/input.rs','crates/gpui/src/window.rs'],
    'longbridge/gpui-kit':['Cargo.toml','crates/component/Cargo.toml','crates/component/src/input/state.rs'],
    'iced-rs/iced':['Cargo.toml','widget/src/text_input.rs'],
    'slint-ui/slint':['Cargo.toml','internal/core/items/text.rs','LICENSE.md'],
    'emilk/egui':['Cargo.toml','crates/egui/src/widgets/text_edit/builder.rs'],
    'rsms/inter':['LICENSE.txt'], 'JetBrains/JetBrainsMono':['OFL.txt'], 'lucide-icons/lucide':['LICENSE']
}
def get(url):
    return subprocess.check_output(['curl','-fsSL','--max-time','20',url]).decode()
def snapshot(repo):
    api='https://api.github.com/repos/'+repo
    sha=subprocess.check_output(['git','ls-remote','https://github.com/'+repo+'.git','HEAD']).decode().split()[0]
    result=dict(sha=sha,files={})
    for path in repos[repo]:
        try:
            lines=get('https://raw.githubusercontent.com/'+repo+'/'+sha+'/'+path).splitlines()
        except subprocess.CalledProcessError:
            try:
                lines=base64.b64decode(json.loads(get(api+'/contents/'+path+'?ref='+sha))['content']).decode().splitlines()
            except (KeyError,subprocess.CalledProcessError):
                result['files'][path]='NOT RUN'
                continue
        matches=[(n,line.strip()[:110]) for n,line in enumerate(lines,1) if re.search(r'(?i)^license|open font license|isc license|MIT License|\bime\b|preedit|accesskit|inputmethod|marked_range|marked_text|struct TextInput|composition|^version =|royalty.free',line)]
        result['files'][path]=dict(url='https://github.com/'+repo+'/blob/'+sha+'/'+path, hits=matches[:6])
    return repo,result
with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
    print(json.dumps(dict(pool.map(snapshot,repos)),indent=2))
