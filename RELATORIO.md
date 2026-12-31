# Aurum Cofre: falhas, correções e pendências

## Como funciona
- Chave pública: HPKE (RFC 9180) com MLKEM768-X25519 (X-Wing, ainda um rascunho do IETF) e AES-256-GCM.
- Senha: PBKDF2-SHA256, 600 mil iterações, e AES-256-GCM.
- Assinatura (0.2): ML-DSA-65 (FIPS 204), com impressão digital de identidade para conferência.
- Biblioteca: somente a padrão do Go 1.27.5, compilada para WebAssembly. Nenhum pacote de terceiros.
- A chave privada é baixada já cifrada com a sua senha.

## Os 27 itens do vídeo

| Item | Situação |
|---|---|
| Autenticação adequada | Não se aplica: não há contas |
| Esconder chaves de API | Não há chaves de API |
| Proteger o banco de dados | Não há banco |
| HTTPS | Só ao publicar na web; o arquivo aberto localmente não usa rede |
| Senhas com hash | Senhas não são guardadas; a chave é derivada com PBKDF2 |
| Validar no servidor | Não há servidor; o formato e o tamanho são conferidos no código de criptografia |
| XSS | Feito: sem innerHTML, mais CSP com hashes (texto com HTML testado) |
| Monitorar atividade suspeita | Não se aplica |
| Rotas de admin | Não há |
| Consultas parametrizadas | Não há consultas |
| Variáveis de ambiente | Nenhum segredo nelas |
| Limite de requisições | Não se aplica |
| CORS | Não há API; a CSP bloqueia conexões |
| Cabeçalhos de segurança | Parcial: CSP e referrer na página. `frame-ancestors`, HSTS e `nosniff` dependem da hospedagem |
| Cookies de sessão | Não usa cookies |
| CSRF | Não há requisições |
| Links de redefinição | Não há. Senha perdida não se recupera |
| Tipo e tamanho de arquivo | Limite de 50 MB; qualquer tipo é aceito, pois o app só cifra |
| Preços e pagamentos | Não há |
| Debug em produção | Sem logs de depuração; binário sem símbolos |
| Atualizar dependências | Sem terceiros; recompilar quando o Go tiver correções |
| Remover pacotes sem uso | Nada a remover |
| Arquivos expostos | A entrega é um único arquivo HTML |
| Segredos no histórico do Git | Não há repositório; o código não tem segredos reais (os testes usam uma senha de exemplo) |
| Revogar chaves vazadas | Manual: gere um par novo e recifre os arquivos |
| Revisão de segurança | Só a minha; falta auditoria independente |
| Testar as proteções | Feito: senha errada, outra chave, dados alterados, senha curta, texto com HTML, ausência de rede |

## Limitações a resolver
1. ~~Sem assinatura digital~~ Resolvido na 0.2 com ML-DSA-65; continua essencial conferir a impressão digital de quem assinou por canal confiável.
2. Confira a chave pública do destinatário por um canal confiável; uma chave trocada permite que outra pessoa leia.
3. PBKDF2 resiste menos a ataques com placas gráficas que o Argon2id, que não está na biblioteca padrão. Use frases longas.
4. O navegador não garante apagar senhas e chaves da memória. Extensões maliciosas ou um aparelho infectado anulam a proteção.
5. O tamanho aproximado do conteúdo continua visível no arquivo cifrado.
6. App Android: APK de lançamento assinado compilado na 0.2, ainda não testado em aparelho real. O APK de debug permite inspeção por USB; nunca use com dados reais.
