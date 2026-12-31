import pathlib, tempfile
from playwright.sync_api import sync_playwright, expect
import re
root = pathlib.Path(__file__).resolve().parent.parent
tmp = pathlib.Path(tempfile.mkdtemp())
PW = 'uma frase bem longa'
with sync_playwright() as p:
    page = p.chromium.launch().new_page(viewport={'width':390,'height':844})
    errs, net = [], []
    page.on('console', lambda m: m.type == 'error' and errs.append(m.text))
    page.on('pageerror', lambda e: errs.append(str(e)))
    page.on('request', lambda r: r.url.startswith('http') and net.append(r.url))
    page.goto((root/'cofre-hibrido.html').as_uri())
    st = page.locator('#status')
    def run(btn):
        page.click('#'+btn); expect(st).not_to_have_text(re.compile('^(Processando|Carregando)'), timeout=60000)
        return st.text_content()
    page.wait_for_selector('#seal:not([disabled])')
    xss = '<img src=x onerror=alert(1)> ção 🔐'
    page.fill('#pass', PW); page.fill('#text', xss); print(run('seal'))
    page.fill('#text', page.input_value('#out')); page.fill('#pass', PW); print(run('open')); assert page.input_value('#out') == xss
    page.fill('#pass', PW+'x'); print(run('open')); assert page.input_value('#out') == ''
    page.fill('#newPass', PW); page.fill('#newPass2', PW)
    with page.expect_download() as d: run('gen')
    d.value.save_as(tmp/'k'); pub = page.input_value('#pub')
    page.check('input[value=key]'); page.fill('#toPub', pub)
    assert len(page.input_value('#pubFp').replace(' ', '')) == 64
    page.check('#sign'); page.set_input_files('#keyFile', tmp/'k'); page.fill('#keyPass', PW)
    data = bytes(range(256))*4096; (tmp/'foto teste.bin').write_bytes(data)
    page.set_input_files('#file', tmp/'foto teste.bin')
    with page.expect_download() as d: print(run('seal'))
    d.value.save_as(tmp/'c.cofre')
    page.set_input_files('#file', tmp/'c.cofre'); page.set_input_files('#keyFile', tmp/'k'); page.fill('#keyPass', PW)
    page.fill('#fromPub', pub)
    with page.expect_download() as d:
        status = run('open'); print(status)
        assert 'Assinatura válida' in status, status
    d.value.save_as(tmp/'out'); assert d.value.suggested_filename == 'foto teste.bin' and (tmp/'out').read_bytes() == data
    for s in page.locator('summary').all(): s.click()
    assert page.locator('details li').count() == 10
    assert page.evaluate('document.documentElement.scrollWidth') <= 390
    assert not errs and not net, (errs, net)
    page.screenshot(path=str(tmp/'tela.png'), full_page=True); print('OK', tmp)
