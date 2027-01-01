# Biblioteca do protocolo Aurum (PACH)

O protocolo Aurum — mensagens cifradas e assinadas que viajam por qualquer
caminho — vive no núcleo Go deste repositório (`src/pach.go`,
`src/prekeys.go`, `src/core.go`), só com a biblioteca padrão do Go.

Programadores podem reutilizar esses arquivos nos próprios projetos
(licença Apache-2.0, mantendo os créditos de Fabio Renato Baum):

- `cfPachSend` / `cfPachReceive`: enviar e receber mensagens .pach.
- `cfPachSendPrekey` / `cfPachReceivePrekey`: sigilo futuro por chaves de uso único.
- Pacotes com anti-duplicado, guarda-e-carrega, TTL e limites anti-abuso.

Exemplo de uso e desenho do protocolo: veja `AUDITORIA.md` e o documento
do PACH. Contribuições são bem-vindas pelo GitHub, com aprovação do autor.
