# Componentes de terceiros

O código do PVault é [MIT](LICENSE). **Nenhum código de terceiros está neste repositório nem dentro do pacote `pvault`**: tudo abaixo vem do Debian, em pacotes separados e por ligação dinâmica. O texto completo de cada licença fica em `/usr/share/doc/<pacote>/copyright` depois de instalado.

As licenças foram conferidas nesses arquivos. Este inventário é informativo, não um parecer jurídico.

## Usados pelo programa

| Componente | Pacote no Debian 13 | Para quê | Licença do que é usado |
|---|---|---|---|
| Qt 6 (Core, Gui, Network, DBus) | `libqt6core6t64`, `libqt6gui6`, `libqt6network6`, `libqt6dbus6` | Base e janela. O Network só serve ao soquete local | LGPL-3.0 (ou GPL-2.0) |
| Qt 6 (Qml, Quick, Quick Controls) | `libqt6qml6`, `libqt6quick6`, `libqt6quickcontrols2-6` e os `qml6-module-*` | Interface | LGPL-3.0 (ou GPL-2.0) |
| Qt 6 SVG | `qt6-svg-plugins` | Ícones | LGPL-3.0 (ou GPL-2.0) |
| Perspicio UI 0.1.4 | `qml6-module-perspicio-ui` | Componentes visuais | MIT |
| OpenSSL 3 (libcrypto) | `libssl3t64` | AES, ChaCha20, SHA, HMAC, PBKDF2, scrypt, HKDF | Apache-2.0 |
| libsodium | `libsodium23` | Aleatoriedade, memória protegida, Salsa20, secretstream | ISC |
| libargon2 | `libargon2-1` | Argon2d e Argon2id | CC0-1.0 ou Apache-2.0 |
| zlib | `zlib1g` | Compactação do KDBX | Zlib |
| zxing-cpp | `libzxing3` | QR Code | Apache-2.0; tabelas de caracteres com a licença Unicode |
| libarchive | `libarchive13t64` | ZIP do Proton Pass | BSD-2-Clause; partes com licenças BSD e MIT equivalentes |
| zxcvbn-c | `libzxcvbn0` | Avaliar a senha mestra | MIT (Expat); duas listas de palavras são CC-BY-SA-3.0 (Mark Burnett e colaboradores do Wikcionário) |
| glibc | `libc6` | Sistema | LGPL-2.1 ou posterior |
| libstdc++ e libgcc | `libstdc++6`, `libgcc-s1` | C++ | GPL-3.0 com a exceção da biblioteca do GCC |

A LGPL permite trocar o Qt por uma versão modificada: como a ligação é dinâmica, basta instalar outra versão compatível dos pacotes.

As bibliotecas acima dependem de outras (por exemplo, `libdbus-1-3`, fontes e drivers gráficos). A lista completa, com versões e licenças, é gerada a cada compilação oficial em `pvault.spdx.json` (SPDX 2.3):

```sh
tools/sbom.py ../pvault_0.1.3_amd64.deb > pvault.spdx.json
```

## Só para compilar e testar

Não vão para o computador de quem instala o pacote.

| Componente | Uso | Licença |
|---|---|---|
| CMake, Ninja, pkgconf, GCC, debhelper | Compilação e pacote | BSD-3-Clause, Apache-2.0, ISC, GPL-3.0 com exceção, GPL-2.0 |
| KeePassXC (`keepassxc-cli`) | Interoperabilidade, como programa separado | GPL-2.0 ou GPL-3.0 |
| dbus-daemon | Barramento de teste | GPL-2.0 ou AFL-2.1 |
| pykeepass, cryptography, PyNaCl, argon2-cffi | Refazer os arquivos de teste | GPL-3.0; Apache-2.0 ou BSD-3-Clause; Apache-2.0; MIT |
| debsecan | Verificação de falhas conhecidas | GPL-2.0 |

Os arquivos em `tests/data` foram gerados para este projeto com dados inventados. Os arquivos de teste de outros projetos citados em `docs/FORMATOS.md` não são distribuídos.

## Atividades do GitHub

O workflow usa `actions/checkout`, `actions/attest` e `actions/upload-artifact` (MIT), fixadas pelo commit.
