# ◆ Aurum Cofre

**Seus arquivos, lacrados para a era quântica.**

Versão atual: **1.0** — cofre, conversa com sigilo futuro e transferência
por QR code, tudo offline.

Cofre e mensageiro de criptografia pós-quântica, de código aberto, que roda
100% no seu aparelho: sem conta, sem servidor, sem rede. O app Android nem
sequer tem permissão de internet — a única permissão é a câmera, só para ler
QR codes dentro do próprio app.

## O que ele faz

- **Cifra textos e arquivos (até 50 MB) com senha**, usando Argon2id
  (64 MiB, resistente a placas de vídeo) + AES-256-GCM. Arquivos antigos
  em PBKDF2 continuam abrindo.
- **Cifra para a chave pública de alguém**, com HPKE (RFC 9180) híbrido
  ML-KEM-768 + X25519 (X-Wing) + AES-256-GCM: resistente a computadores
  quânticos e aos clássicos ao mesmo tempo.
- **Assina com ML-DSA-65 (FIPS 204)**: quem recebe confere que foi você,
  comparando a impressão digital da sua identidade por um canal confiável.
- **Uma identidade, duas chaves**: ao gerar suas chaves, você recebe uma chave
  pública única (cifrar + assinar) e uma impressão digital de 256 bits para
  conferência. A chave privada já nasce cifrada com a sua senha.
- **Conversar — protocolo Aurum (PACH)**: mensagens cifradas e assinadas num
  arquivo `.pach` que viaja por qualquer caminho — WhatsApp, e-mail, pen
  drive, de mão em mão. Quem carrega não lê nada. Pacotes com anti-duplicado,
  expiração, anti-abuso e anti-replay.
- **Sigilo futuro**: pacotes de chaves de uso único — cada mensagem usa uma
  chave descartável, apagada ao abrir. Se a identidade vazar um dia, as
  conversas passadas continuam fechadas.
- **Transferência por QR code**: o arquivo já cifrado vira uma sequência de
  QR codes com o emblema dourado do cofre no centro, para ler com a câmera do
  outro aparelho (até 2 MB). O QR carrega só o arquivo lacrado — nunca a
  senha, nunca a chave.
- **Contatos** salvos no aparelho (só chaves públicas), tema escuro dourado,
  abas Cofre, Conversar, Contatos e Sobre.

Núcleo em Go 1.27 compilado para WebAssembly e embutido numa única página.
Dependências mínimas e vendorizadas no repositório: Argon2id/BLAKE2b do
x/crypto (BSD) e bibliotecas de QR code de código aberto — créditos em
[LICENCAS-TERCEIROS.md](LICENCAS-TERCEIROS.md).

## Como usar

1. Gere seu par de chaves e guarde o arquivo `chave-privada.cofrekey` e a
   senha. Sem os dois, não há recuperação — nem para nós.
2. Compartilhe sua chave pública e confira a impressão digital com quem for
   te enviar arquivos.
3. Para enviar: cole a chave pública do destinatário, marque "Assinar" e
   cifre. Para receber: escolha sua chave privada, digite a senha e, se
   quiser garantia de quem enviou, cole a chave pública de quem deveria ter
   assinado.
4. Para conversar: aba Conversar, escolha o contato, escreva e gere o
   `.pach` — ou mostre em QR code para o aparelho ao lado ler com a câmera.

Arquivos antigos (versão 0.1, sem assinatura) continuam abrindo, com aviso
claro de que não têm assinatura.

## Segurança, sem exagero

Este projeto **ainda não passou por auditoria independente** e não deve ser
usado para dados críticos. As limitações conhecidas estão em
[RELATORIO.md](RELATORIO.md) e a revisão interna de segurança em
[AUDITORIA.md](AUDITORIA.md). Achou uma falha? Veja [SECURITY.md](SECURITY.md).

## Compilar

Veja [COMO-COMPILAR.md](COMO-COMPILAR.md). Resumo: Go 1.27 para a página
(`python3 build.py`), Android SDK 35 + JDK 17 para o APK (`./build-apk.sh`).

## Licença

Apache License 2.0 — use, estude, modifique e compartilhe. Veja [LICENSE](LICENSE).

Criado por **Fabio Renato Baum**. Contribuições são bem-vindas:
[CONTRIBUTING.md](CONTRIBUTING.md).
