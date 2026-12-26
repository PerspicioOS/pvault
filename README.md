# PVault

Senhas, códigos de verificação em duas etapas e notas seguras do Perspicio OS. Funciona sem internet: sem contas, sem nuvem, sem telemetria e sem nada rodando em segundo plano.

![Senhas](docs/imagens/senhas.png)

## Instalar (Debian 13)

A Perspicio UI 0.1.4 (`qml6-module-perspicio-ui`) precisa estar instalada. Depois, na pasta do PVault:

```sh
./build-deb.sh
sudo apt install ../pvault_0.1.3_amd64.deb
```

Para desenvolver sem empacotar: `./build.sh`.

## O que ele faz

- **Dois cofres separados.** Senhas e notas ficam em um, os códigos 2FA em outro, cada um com sua senha. Uma opção, desligada por padrão, tenta a mesma senha nos dois.
- **Formato aberto.** Os cofres são KDBX 4 e abrem no KeePass 2 e no KeePassXC. Evite gravações simultâneas com outros programas.
- **Senhas:** categorias, favoritos, pesquisa, gerador, histórico de versões e lixeira.
- **Autenticador:** TOTP, HOTP e Steam, contagem regressiva, leitura de QR Code por imagem ou área de transferência.
- **Importar e exportar:** KeePass, Bitwarden, Proton Pass, Firefox, Chrome, Proton Authenticator, Google Authenticator, Aegis, 2FAS e Ente Auth. Limites de cada um: [docs/FORMATOS.md](docs/FORMATOS.md).
- **Proteção:** bloqueio por inatividade, suspensão e bloqueio de tela; senhas copiadas somem da área de transferência; gravação atômica e backups cifrados. Detalhes: [docs/SEGURANCA.md](docs/SEGURANCA.md).

Atalhos: Ctrl+N novo, Ctrl+F pesquisar, Ctrl+G gerador, Ctrl+I importar, Ctrl+L bloquear tudo, Ctrl+, configurações.

## Organização do código

| Pasta | Conteúdo |
|---|---|
| `src/core/crypto` | Chamadas à OpenSSL, libsodium e libargon2, com limites de parâmetros |
| `src/core/kdbx` | Leitura e gravação do KDBX 4 |
| `src/core/vault`, `vaultfile`, `safefile` | Regras do cofre; backups; gravação atômica, permissões e travas |
| `src/core/otp` | Códigos, `otpauth`, migração do Google e QR Code |
| `src/core/transfer` | Importação e exportação |
| `src/app` | Ponte com o QML: cofres, bloqueio, área de transferência |
| `qml` | Interface, com a Perspicio UI |
| `tests` | Testes automáticos e geradores dos arquivos de teste |
| `tools`, `ci` | SBOM, verificação de falhas conhecidas e imagem de compilação fixada |

## Dependências

Todas vêm do Debian 13, por ligação dinâmica. Nenhum código de terceiros está no repositório.

| Biblioteca | Para quê | Licença |
|---|---|---|
| Qt 6 (Core, Gui, Qml, Quick, DBus, Network) | Interface. O módulo Network só é usado para o soquete local de instância única | LGPL-3.0 |
| Perspicio UI | Componentes visuais | MIT |
| OpenSSL 3 (libcrypto) | AES, ChaCha20, SHA, HMAC, PBKDF2, scrypt, HKDF | Apache-2.0 |
| libsodium | Aleatoriedade, memória protegida, Salsa20, secretstream | ISC |
| libargon2 | Argon2d e Argon2id | CC0-1.0 ou Apache-2.0 |
| zlib | Compactação do KDBX | Zlib |
| zxing-cpp | QR Code | Apache-2.0 |
| libarchive | ZIP do Proton Pass | BSD-2-Clause |
| zxcvbn-c | Avaliação da senha mestra | MIT, com listas CC-BY-SA-3.0 |

Só para os testes: KeePassXC (GPL-2.0 ou GPL-3.0), executado como programa separado, e dbus-daemon.

Inventário completo: [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).

Licença do PVault: [MIT](LICENSE). Falhas de segurança: [SECURITY.md](SECURITY.md). Testes e limitações: [docs/RELATORIO-0.1.3.md](docs/RELATORIO-0.1.3.md).
