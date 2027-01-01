import base64, hashlib, os, pathlib, subprocess
root = pathlib.Path(__file__).parent; src = root/'src'
ver = subprocess.check_output(['go','version'], text=True)
assert 'go1.27' in ver, f'Este projeto exige Go 1.27.x (crypto/mldsa); encontrado: {ver.strip()}'
goroot = subprocess.check_output(['go','env','GOROOT'], text=True).strip()
subprocess.run(['go','build','-trimpath','-ldflags=-s -w','-o','../app.wasm','.'], cwd=src, check=True, env={**os.environ,'GOOS':'js','GOARCH':'wasm'})
js = [pathlib.Path(goroot,'lib/wasm/wasm_exec.js').read_text(), (src/'app.js').read_text()]
css = (src/'style.css').read_text()
h = lambda s: "'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()
page = (src/'page.html').read_text().replace('__HASHES__', ' '.join(map(h, js))).replace('__STYLE__', h(css)).replace('__CSS__', css)
page = page.replace('__WASM__', base64.b64encode((root/'app.wasm').read_bytes()).decode()).replace('__WASMEXEC__', js[0]).replace('__APP__', js[1])
assert all(x not in page for x in ['__HASHES__','__STYLE__','__CSS__','__WASM__','__WASMEXEC__','__APP__']), 'placeholder não substituído na página'
assert '</script>' not in js[1], 'app.js não pode conter </script>'
for destino in [root/'cofre-hibrido.html', root/'android/app/src/main/assets/index.html']:
    tmp = destino.with_suffix('.tmp'); tmp.write_text(page); tmp.replace(destino)
(root/'app.wasm').unlink()
