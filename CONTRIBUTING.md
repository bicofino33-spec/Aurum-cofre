# Contribuindo

Obrigado por querer ajudar o Aurum Cofre a ficar mais forte.

1. Rode os testes antes e depois da sua mudança:
   `cd src && go vet ./... && go test ./...`
2. Mudanças no formato de arquivo precisam de teste de compatibilidade com
   os arquivos de `testdata/` e de discussão prévia em issue.
3. Criptografia: só biblioteca padrão do Go, parâmetros nunca lidos do
   arquivo, erros genéricos para senha/chave errada.
4. Textos da interface em português brasileiro simples e honesto: nunca
   prometer mais segurança do que o código entrega.
5. Nunca inclua chaves, senhas ou arquivos `.jks` em commits.
