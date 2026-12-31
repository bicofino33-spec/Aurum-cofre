# Revisão de segurança e posição sobre auditoria

Revisão interna feita em 2026-12-31 sobre todo o código (`src/`, `android/`,
build e CI). **Isto não é uma auditoria independente**: quem revisou participou
da construção. Auditoria independente de verdade exige uma equipe externa, sem
vínculo com o projeto, contratada para tentar quebrar o app — este documento
prepara o terreno para ela e registra o que já foi corrigido.

## Posição resumida

Não foi encontrada quebra criptográfica nem falha crítica explorável no desenho.
Os riscos reais são de distribuição (APK de teste depurável), de uso (não
conferir a chave/impressão digital de quem envia) e as limitações já declaradas
(PBKDF2 em vez de Argon2id, sem sigilo futuro, tamanho do conteúdo visível).
**Recomendação: não usar para dados críticos até uma auditoria independente.**

## Corrigido nesta versão

- **Assinatura ML-DSA-65** com separação de domínio, amarrada ao destinatário e
  ao texto cifrado; verificação antes de decifrar; envelope sem assinatura
  nunca é tratado como assinado.
- **Impressão digital de identidade** (SHA-256 das duas chaves públicas)
  exibida ao gerar e ao abrir conteúdo assinado.
- **Compatibilidade testada** com arquivos gerados pela versão 0.1
  (`testdata/`), fuzzing dos parsers e testes de adulteração da assinatura.
- **Ponte Android** valida nome e tamanho por conta própria, trata erros sem
  travar, não aceita salvamentos sobrepostos e zera os bytes pendentes.
- **Página**: senhas limpas após cada operação, base64 inválido/gigante com
  erro claro, nome de arquivo decifrado validado e extensão executável
  neutralizada com `.txt`.
- **Núcleo**: limite máximo de senha, tamanho mínimo conferido antes do
  PBKDF2, erro do gerador aleatório tratado.
- **Build/CI**: CI reconstrói a página a partir do código-fonte e falha se o
  HTML versionado divergir; `build.py` exige Go 1.27 e confere os
  placeholders; release com minificação e assinatura própria via
  `keystore.properties` fora do Git; `build-apk.sh` compila sem Gradle.

## Pendências conhecidas (aceitas por ora, declaradas)

1. PBKDF2-SHA256 resiste menos a GPU que Argon2id (fora da biblioteca padrão).
   Use frases-senha longas.
2. Sem sigilo futuro nem revogação: quem obtém sua chave privada e senha abre
   todo o histórico. Gere um par novo se suspeitar de vazamento.
3. O tamanho aproximado do conteúdo fica visível no arquivo cifrado.
4. Assinatura prova autoria para qualquer pessoa com o arquivo, para sempre:
   você ganha autenticação e perde negabilidade.
5. Arquivo de 50 MB usa muita memória no Android (cópias em base64 na ponte).
6. MLKEM768-X25519 (X-Wing) ainda é rascunho do IETF; se o rascunho mudar,
   será preciso manter leitor do formato atual.

## Para a auditoria independente

Pacote pronto para enviar a uma firma ou programa de auditoria (ex.: OSTIF e
firmas especializadas em criptografia aplicada):

- Este repositório completo, com testes e fixtures de compatibilidade.
- Modelo de ameaça: aparelho não comprometido; atacante com acesso aos
  arquivos cifrados, às chaves públicas e ao canal de troca de chaves; sem
  acesso à chave privada nem à senha.
- Perguntas para o auditor: formato v2 e assinatura, ponte WebView/Android,
  CSP e página única, processo de build e assinatura do APK.
- Critério de saída: relatório público, correções aplicadas e nova rodada de
  testes antes de recomendar uso com dados críticos.
