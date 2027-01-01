'use strict';
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const MAX = 50 * 1024 * 1024;
const say = (t, bad) => { $('status').textContent = t; $('status').className = bad ? 'bad' : ''; };
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode(...u.subarray(i, i + 32768)); return btoa(s); };
const unb64 = s => {
  const t = s.replace(/\s+/g, '');
  if (t.length > 72 * 1024 * 1024) throw new Error('Texto grande demais (limite de 50 MB).');
  try { return Uint8Array.from(atob(t), c => c.charCodeAt(0)); }
  catch { throw new Error('Texto inválido: confira se copiou o conteúdo inteiro, sem faltar pedaço.'); }
};
const fmtFp = fp => fp ? fp.replace(/(.{4})/g, '$1 ').trim() : '';
const ok = r => { if (r.error) throw new Error(r.error); return r; };
function save(bytes, name) {
  const safe = name.replace(/[^\p{L}\p{N}._ -]/gu, '_').replace(/^\.+/, '').slice(0, 120) || 'arquivo';
  if (window.AndroidSave) return window.AndroidSave.save(safe, b64(bytes));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  a.download = safe;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
async function readFile(input) {
  const f = input.files[0];
  if (!f) return null;
  if (f.size > MAX + 4096) throw new Error('Limite de 50 MB excedido.');
  return new Uint8Array(await f.arrayBuffer());
}
function action(id, fn) {
  $(id).addEventListener('click', async () => {
    const buttons = document.querySelectorAll('button');
    buttons.forEach(b => b.disabled = true);
    say('Processando…');
    await new Promise(r => setTimeout(r, 30));
    try { say(await fn()); } catch (e) { say(e.message, true); }
    $('pass').value = $('keyPass').value = '';
    buttons.forEach(b => b.disabled = false);
  });
}
const mode = () => document.querySelector('input[name=mode]:checked').value;
function syncMode() {
  $('passBox').hidden = mode() !== 'pass';
  $('keyBox').hidden = mode() !== 'key';
}
document.querySelectorAll('input[name=mode]').forEach(r => r.addEventListener('change', syncMode));

action('gen', async () => {
  const p = $('newPass').value;
  if (p !== $('newPass2').value) throw new Error('As senhas não conferem.');
  const r = ok(cfGenerate(p));
  $('pub').value = b64(r.pub);
  const fp = ok(cfFingerprint(r.pub)).fp; $('pubFp').value = fmtFp(fp); drawIdenticon(fp);
  save(r.priv, 'chave-privada.cofrekey');
  $('newPass').value = $('newPass2').value = '';
  return 'Chaves criadas. Guarde o arquivo da chave privada: sem ele e a senha, não há recuperação.';
});

action('seal', async () => {
  $('out').value = '';
  const file = await readFile($('file'));
  const text = $('text').value;
  if (!file && !text) throw new Error('Escreva um texto ou escolha um arquivo.');
  const name = enc.encode(file ? $('file').files[0].name.slice(0, 120) : '');
  const body = file || enc.encode(text);
  if (body.length > MAX) throw new Error('Limite de 50 MB excedido.');
  const plain = new Uint8Array(2 + name.length + body.length);
  plain.set([name.length >> 8, name.length & 255]); plain.set(name, 2); plain.set(body, 2 + name.length);
  let r;
  if (mode() === 'pass') r = ok(cfSealPass($('pass').value, plain));
  else {
    if (!$('toPub').value.trim()) throw new Error('Cole a chave pública do destinatário.');
    if ($('sign').checked) {
      const key = await readFile($('keyFile'));
      if (!key) throw new Error('Para assinar, escolha o arquivo da sua chave privada.');
      r = ok(cfSealKeySigned(unb64($('toPub').value), plain, key, $('keyPass').value));
    } else r = ok(cfSealKey(unb64($('toPub').value), plain));
  }
  const signedMsg = mode() === 'key' && $('sign').checked ? ' e assinado' : '';
  if (file) { save(r.data, 'arquivo-cifrado.cofre'); return 'Arquivo cifrado' + signedMsg + ' e baixado.'; }
  $('out').value = b64(r.data);
  return 'Texto cifrado' + signedMsg + '. Copie o resultado abaixo.';
});

action('open', async () => {
  $('out').value = '';
  let data = await readFile($('file'));
  if (!data) {
    if (!$('text').value.trim()) throw new Error('Cole o texto cifrado ou escolha um arquivo .cofre.');
    data = unb64($('text').value);
  }
  let r;
  if (mode() === 'pass') r = ok(cfOpenPass($('pass').value, data));
  else {
    const key = await readFile($('keyFile'));
    if (!key) throw new Error('Escolha o arquivo da sua chave privada.');
    const expected = $('fromPub').value.trim() ? unb64($('fromPub').value) : null;
    r = ok(cfOpenKey(key, $('keyPass').value, data, expected));
  }
  if (r.data.length < 2) throw new Error('Conteúdo inválido.');
  const n = (r.data[0] << 8) | r.data[1];
  if (2 + n > r.data.length) throw new Error('Conteúdo inválido.');
  const body = r.data.subarray(2 + n);
  let sigMsg = '';
  if (mode() === 'key') {
    sigMsg = r.signed
      ? ' Assinatura válida' + (r.signedAt ? ' de ' + new Date(r.signedAt * 1000).toLocaleString('pt-BR') : '') + ', impressão digital de quem assinou: ' + fmtFp(r.signer) + '. Confira se é de quem você espera.'
      : ' Atenção: este conteúdo NÃO tem assinatura, não dá para saber quem enviou.';
  }
  if (n) {
    let name = dec.decode(r.data.subarray(2, 2 + n));
    if (/\.(apk|exe|msi|bat|cmd|com|scr|jar|html?|js|vbs|ps1|sh|dmg|pkg|deb|rpm)$/i.test(name)) {
      name += '.txt';
      sigMsg += ' O nome original parecia executável, então salvei com .txt no fim por segurança.';
    }
    save(body, name); return 'Arquivo decifrado e baixado.' + sigMsg;
  }
  $('out').value = new TextDecoder('utf-8', { fatal: true }).decode(body);
  return 'Texto decifrado.' + sigMsg;
});

action('clear', async () => {
  document.querySelectorAll('textarea, input[type=password], input[type=file]').forEach(e => e.value = '');
  return 'Campos limpos.';
});

(async () => {
  try {
    const go = new Go();
    const { instance } = await WebAssembly.instantiate(unb64($('wasm').textContent), go.importObject);
    go.run(instance);
    document.querySelectorAll('button').forEach(b => b.disabled = false);
    say('Pronto.');
  } catch (e) { say('Este navegador não conseguiu carregar o motor de criptografia.', true); }
})();

// ---- Contatos (só chaves públicas), cópia, força da senha e autoteste ----
const loadContacts = () => { try { return JSON.parse(localStorage.getItem('aurum-contatos') || '[]'); } catch { return []; } };
function refreshContacts() {
  const sel = $('contacts'); sel.textContent = '';
  for (const c of loadContacts()) {
    const o = document.createElement('option');
    o.value = c.pub; o.textContent = c.name + ' — ' + fmtFp(c.fp).slice(0, 19) + '…';
    sel.appendChild(o);
  }
  if (!sel.options.length) { const o = document.createElement('option'); o.textContent = '(nenhum contato salvo)'; sel.appendChild(o); }
}
action('saveContact', async () => {
  const name = $('contactName').value.trim().slice(0, 60);
  const pub = $('contactPub').value.trim();
  if (!name || !pub) throw new Error('Escreva o nome e cole a chave pública do contato.');
  const fp = ok(cfFingerprint(unb64(pub))).fp;
  if (!fp) throw new Error('Essa chave é antiga ou inválida: peça uma chave nova ao contato.');
  const list = loadContacts().filter(c => c.fp !== fp);
  list.push({ name, pub, fp });
  localStorage.setItem('aurum-contatos', JSON.stringify(list));
  $('contactName').value = $('contactPub').value = '';
  refreshContacts();
  return 'Contato salvo. Impressão digital: ' + fmtFp(fp) + '. Confira com a pessoa por outro canal.';
});
action('useContact', async () => {
  if (!$('contacts').value) throw new Error('Nenhum contato salvo.');
  document.querySelector('input[value=key]').checked = true; syncMode();
  $('toPub').value = $('contacts').value;
  return 'Destinatário preenchido com o contato escolhido.';
});
action('useSigner', async () => {
  if (!$('contacts').value) throw new Error('Nenhum contato salvo.');
  document.querySelector('input[value=key]').checked = true; syncMode();
  $('fromPub').value = $('contacts').value;
  return 'Assinante esperado preenchido: só abre se for essa pessoa.';
});
action('delContact', async () => {
  const v = $('contacts').value;
  localStorage.setItem('aurum-contatos', JSON.stringify(loadContacts().filter(c => c.pub !== v)));
  refreshContacts();
  return 'Contato apagado deste aparelho.';
});
action('copyPub', async () => { await navigator.clipboard.writeText($('pub').value); return 'Chave pública copiada.'; });
action('copyFp', async () => { await navigator.clipboard.writeText($('pubFp').value); return 'Impressão digital copiada.'; });
action('verifyKey', async () => {
  const key = await readFile($('keyFile'));
  if (!key) throw new Error('Escolha o arquivo da sua chave privada na seção de cifrar/decifrar.');
  const r = ok(cfVerifyKey(key, $('keyPass').value));
  return 'Sua cópia de segurança funciona. Impressão digital: ' + fmtFp(r.fp);
});
action('selfTest', async () => {
  const pw = 'frase de autoteste bem longa';
  const a = ok(cfGenerate(pw)), b = ok(cfGenerate(pw));
  const msg = enc.encode('autoteste');
  const sealed = ok(cfSealKeySigned(b.pub, msg, a.priv, pw));
  const opened = ok(cfOpenKey(b.priv, pw, sealed.data, a.pub));
  if (!opened.signed || dec.decode(opened.data) !== 'autoteste') throw new Error('Autoteste falhou.');
  return 'Autoteste aprovado: gerar, cifrar, assinar, conferir e decifrar funcionam neste aparelho.';
});
$('newPass').addEventListener('input', () => {
  const p = $('newPass').value;
  const score = [p.length >= 12, p.length >= 20, /\d/.test(p), /[^\p{L}\p{N}\s]/u.test(p), p.trim().split(/\s+/).length >= 4].filter(Boolean).length;
  $('strength').textContent = !p ? '' : 'Força da senha: ' + ['muito fraca', 'fraca', 'razoável', 'boa', 'forte', 'excelente'][score] + '. Frases longas com várias palavras protegem melhor.';
});
function drawIdenticon(fp) {
  const cells = [];
  for (let i = 0; i < 25; i++) {
    const on = parseInt(fp.substr(i * 2, 2), 16) % 2 === 0;
    if (on) cells.push('<rect x="' + (i % 5) * 20 + '" y="' + Math.floor(i / 5) * 20 + '" width="20" height="20" fill="#c9971c"/>');
  }
  $('identicon').innerHTML = '<svg viewBox="0 0 100 100" role="img" aria-label="Desenho da sua identidade">' + cells.join('') + '</svg>';
}
refreshContacts();

// ---- Conversar: protocolo Aurum (PACH) por arquivo .pach ----
action('chatSend', async () => {
  const text = $('chatText').value;
  if (!text) throw new Error('Escreva a mensagem.');
  if (!$('toPub').value.trim()) throw new Error('Preencha a chave pública do destinatário na seção 2 (ou use um contato salvo).');
  const key = await readFile($('keyFile'));
  if (!key) throw new Error('Escolha o arquivo da sua chave privada na seção 2: toda mensagem do protocolo é assinada.');
  const r = ok(cfPachSend(unb64($('toPub').value), enc.encode(text), key, $('keyPass').value));
  save(r.data, 'mensagem.pach');
  $('chatText').value = '';
  return 'Arquivo mensagem.pach gerado e baixado. Envie por qualquer caminho: quem carrega não lê nada.';
});
action('chatReceive', async () => {
  $('chatOut').value = '';
  const data = await readFile($('chatFile'));
  if (!data) throw new Error('Escolha o arquivo .pach recebido.');
  const key = await readFile($('keyFile'));
  if (!key) throw new Error('Escolha o arquivo da sua chave privada na seção 2.');
  const expected = $('fromPub').value.trim() ? unb64($('fromPub').value) : null;
  const r = ok(cfPachReceive(key, $('keyPass').value, data, expected));
  $('chatOut').value = new TextDecoder('utf-8', { fatal: true }).decode(r.data);
  return 'Mensagem aberta. Assinatura válida' + (r.signedAt ? ' de ' + new Date(r.signedAt * 1000).toLocaleString('pt-BR') : '') + ', impressão digital de quem enviou: ' + fmtFp(r.signer) + '. Confira se é de quem você espera.' + (r.dups ? ' Pacotes duplicados descartados: ' + r.dups + '.' : '');
});

// ---- v0.5: abas e conversa em balões ----
function showTab(name) {
  document.querySelectorAll('#tabs .tab').forEach(b => b.classList.toggle('on', b.dataset.tab === name));
  document.querySelectorAll('section[data-tab]').forEach(s => { s.hidden = s.dataset.tab !== name; });
  window.scrollTo({ top: 0, behavior: 'smooth' });
}
document.querySelectorAll('#tabs .tab').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
showTab('cofre');
function bubble(text, who, meta) {
  const d = document.createElement('div');
  d.className = 'bubble ' + who;
  d.textContent = text;
  if (meta) { const s = document.createElement('small'); s.textContent = meta; d.appendChild(s); }
  $('chatBubbles').appendChild(d);
  d.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
const _chatSendBtn = $('chatSend');
_chatSendBtn.addEventListener('click', () => {
  const t = $('chatText').value.trim();
  if (t) setTimeout(() => { if (!$('chatText').value) bubble(t, 'me', 'lacrada e assinada · arquivo .pach gerado'); }, 600);
});
const _chatOutObs = new MutationObserver(() => {
  const t = $('chatOut').value.trim();
  if (t) bubble(t, 'them', 'assinatura conferida');
});
_chatOutObs.observe($('chatOut'), { attributes: false, childList: true, characterData: true, subtree: true });

// ---- v0.6: conversa completa na própria aba ----
function syncChatFields() {
  const pub = $('chatToPub').value.trim();
  if (pub) $('toPub').value = pub;
  const kf = $('chatKeyFile').files[0];
  if (kf) { const dt = new DataTransfer(); dt.items.add(kf); $('keyFile').files = dt.files; }
  if ($('chatKeyPass').value) $('keyPass').value = $('chatKeyPass').value;
  const mode = document.querySelector('input[value=key]');
  if (mode) { mode.checked = true; syncMode(); }
}
function fillChatContacts() {
  const sel = $('chatContact');
  const cur = sel.value;
  sel.innerHTML = '<option value="">— escolha um contato ou cole a chave abaixo —</option>';
  for (const c of loadContacts()) {
    const o = document.createElement('option');
    o.value = c.pub; o.textContent = c.name;
    sel.appendChild(o);
  }
  sel.value = cur;
}
$('chatContact').addEventListener('change', () => { if ($('chatContact').value) $('chatToPub').value = $('chatContact').value; });
document.querySelector("button[data-tab='conversar']").addEventListener('click', fillChatContacts);
$('chatSend').addEventListener('click', syncChatFields, true);
$('chatReceive').addEventListener('click', syncChatFields, true);
setInterval(() => { if (!$('chatKeyPass').value && $('keyPass').value === '') return; }, 60000);
