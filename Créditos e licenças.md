# Créditos e licenças

**Aurum Cofre — criado por Fabio Renato Baum.**

O Aurum Cofre é Apache-2.0 (veja LICENSE), com autoria de Fabio Renato Baum. Componentes de terceiros
vendorizados neste repositório, com seus créditos:

- **Argon2id e BLAKE2b** (`src/internal/argon2`, `src/internal/blake2b`):
  do projeto Go x/crypto, licença BSD de 3 cláusulas — texto completo em
  `src/internal/argon2/LICENSE-x-crypto`.
- **QR Code Generator for JavaScript** (embutido em `src/app.js`):
  Copyright (c) 2009 Kazuhiko Arase, licença MIT.
- **jsQR** (embutido em `src/app.js`): biblioteca de leitura de QR codes,
  licença Apache-2.0, do projeto cozmo/jsQR.

As bibliotecas de QR são usadas apenas para mostrar e ler QR codes dentro
do aparelho; nada é enviado para fora.
