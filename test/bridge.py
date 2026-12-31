import pathlib
from playwright.sync_api import sync_playwright, expect
root = pathlib.Path(__file__).resolve().parent.parent
with sync_playwright() as p:
    page = p.chromium.launch().new_page()
    page.add_init_script("window.saved=[];window.AndroidSave={save:(n,d)=>saved.push([n,d.length])}")
    page.goto((root/'android/app/src/main/assets/index.html').as_uri())
    expect(page.locator('#gen')).to_be_enabled(timeout=60000)
    page.fill('#newPass', 'uma frase bem longa'); page.fill('#newPass2', 'uma frase bem longa'); page.click('#gen')
    expect(page.locator('#status')).to_contain_text('Chaves criadas', timeout=60000)
    saved = page.evaluate('saved'); assert saved[0][0] == 'chave-privada.cofrekey' and saved[0][1] > 0
    print('ponte OK')
