# Mudanças

## 0.3 — 2026-12-31
- Contatos salvos no aparelho (só chaves públicas), com impressão digital.
- Assinatura com data e hora, exibida ao abrir.
- Enchimento por faixas de tamanho: quem vê o arquivo cifrado não sabe o
  tamanho exato do conteúdo.
- Desenho da identidade, botões de copiar, medidor de força da senha,
  conferência da cópia de segurança e autoteste no próprio app.

## 0.2 — 2026-12-31
- Nome e identidade visual: **Aurum Cofre**.
- Assinatura digital ML-DSA-65 (FIPS 204) no modo chave pública, com
  impressão digital de identidade e conferência do assinante esperado.
- Chaves v2 (cifrar + assinar numa identidade só); chaves e arquivos da
  versão 0.1 continuam abrindo, com aviso quando não há assinatura.
- Revisão interna de segurança: correções na ponte Android, na página e no
  processo de build (ver AUDITORIA.md).
- Código aberto sob Apache License 2.0, com README, SECURITY e CONTRIBUTING.

## 0.1 — 2026-12-24
- Cifra com senha e com chave pública híbrida ML-KEM-768 + X25519.
- App Android sem permissão de internet.
