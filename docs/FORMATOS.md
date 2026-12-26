# Formatos de importação e exportação

O formato é reconhecido pelo conteúdo do arquivo. Nada entra no cofre antes do resumo ser confirmado, e itens idênticos aos que já existem são ignorados.

Nas colunas de teste:

- **Real**: arquivo de teste publicado pelo projeto indicado.
- **Independente**: arquivo feito, ou aberto, com bibliotecas diferentes das do PVault.
- **Ida e volta**: exportado e reimportado pelo próprio PVault.

**Nenhum arquivo foi importado dentro dos aplicativos de celular, do Bitwarden, do Proton Pass, do Firefox ou do Chrome.** Antes de apagar o original, confira no aplicativo de destino.

| Aplicativo | Importa | Exporta | Testado com |
|---|---|---|---|
| KeePass e KeePassXC | KDBX 4.0 e 4.1 (senha, arquivo-chave); CSV do KeePassXC | KDBX 4 | Real (KeePassXC), pykeepass e `keepassxc-cli` 2.7.9 nos dois sentidos, CSV inclusive |
| Bitwarden | JSON, JSON com senha (PBKDF2 e Argon2id), CSV | JSON, JSON com senha | Real (Proton, Aegis) para JSON; independente para os cifrados |
| Proton Pass | ZIP e JSON sem senha, CSV | CSV | Real (Proton) |
| Firefox | CSV | CSV | Real (Proton) |
| Chrome, Edge, Brave | CSV | CSV | Real (Proton) para o Chrome |
| Proton Authenticator | JSON, JSON com senha (versão 1) | Os dois | Real (Aegis); independente na exportação |
| Google Authenticator | QR Code “Transferir contas” em imagem | QR Code na tela | Exemplo público do formato e ida e volta pela imagem |
| Aegis | JSON, JSON cifrado | Os dois | Real (Aegis); a exportação cifrada abre no `decrypt.py` do Aegis |
| 2FAS | Versões 1 a 4, abertas e cifradas | JSON aberto, versão 4 | Real (Aegis) na importação; ida e volta na exportação |
| Ente Auth | Texto, JSON cifrado (versão 1) | Os dois | Real (Aegis) para o texto; independente para o cifrado |

## Limites e recusas

Existem para que um arquivo malfeito seja recusado, e não importado pela metade. Valem por arquivo:

- 64 MiB (256 MiB para KDBX), 50.000 itens, 500 campos extras por item e 1 milhão de caracteres por texto.
- JSON com até 40 níveis; CSV com até 64 colunas.
- Imagens com até 32 MiB, 8192 pixels de lado e 36 megapixels; 20 imagens por vez e 16 códigos por imagem.
- **CSV:** toda linha precisa ter o mesmo número de colunas do cabeçalho. Aspas soltas e colunas repetidas também são recusadas. O erro diz a linha, nunca o conteúdo.
- **Google Authenticator:** conta com algoritmo, quantidade de dígitos ou tipo desconhecido fica de fora, com aviso.
- **Chaves 2FA (Base32):** `=` fora do lugar e comprimentos impossíveis são recusados. Bits que sobram no último caractere são aceitos, porque há serviços que os geram; ao digitar uma chave assim, o PVault pede confirmação.
- **Códigos com 4 ou 5 dígitos:** contas novas têm no mínimo 6. As que já existem num cofre ou vêm de outro aplicativo são mantidas, com aviso.

## Exportação em CSV e planilhas

Um valor que começa com `=`, `+`, `-` ou `@` seria tratado como fórmula por uma planilha. O PVault **não altera** esses valores, porque a senha chegaria errada ao aplicativo de destino. Ele avisa quantos há. Não abra o CSV numa planilha: importe-o direto e apague-o.

## O que não entra

- **KDBX 3.1 e anteriores** e cofres com cifra **Twofish**. Abra no KeePassXC e salve como KDBX 4 com AES-256 ou ChaCha20.
- **YubiKey** e outros desafios por hardware no KDBX.
- **Proton Pass cifrado com PGP** e **Bitwarden “restrito à conta”**. O PVault explica como exportar de outro jeito.
- **Passkeys** e **anexos** não são importados de outros formatos. Anexos de um KDBX usado como cofre são preservados, mas não aparecem no PVault.
- Códigos mOTP, Yandex e com MD5.
- Itens que estavam na lixeira do aplicativo de origem.

Cartões, identidades, redes Wi-Fi e chaves SSH viram notas seguras com campos. Um código 2FA que o PVault não entende fica guardado como campo extra, sem se perder.

## O que cada destino não aceita

- **Firefox e Chrome:** só itens com senha e endereço; sem códigos 2FA. O Firefox também não recebe notas.
- **Google Authenticator:** só 6 ou 8 dígitos e troca a cada 30 segundos.
- **Proton Authenticator:** sem HOTP.
- **2FAS:** a exportação cifrada não está disponível nesta versão.

O PVault avisa quantos itens ficaram de fora.

## Como o 2FA é gravado no KDBX

- TOTP e Steam: atributo `otp` com `otpauth://`, como o KeePassXC. Também são lidos `TimeOtp-*` (KeePass 2) e `TOTP Seed` (KeeTrayTOTP).
- HOTP: `HmacOtp-Secret-Base32` e `HmacOtp-Counter`, como o KeePass 2. O KeePassXC não gera HOTP.
- O KeePass 2 lê `TimeOtp-*`, não `otp`. Se o item já tem `TimeOtp-*`, o PVault mantém os dois atualizados.

## Refazer os testes

```sh
python3 tests/data/generate.py          # arquivos cifrados independentes
python3 tests/data/generate_kdbx.py     # cofres com o pykeepass
PVAULT_EXPORT_DIR=/tmp/saidas ./build/tests/tst_transfer exportsRoundTrip
python3 tests/verify_exports.py /tmp/saidas
```

Os arquivos “reais” têm outras licenças e não são distribuídos aqui. Para usá-los, junte-os numa pasta com um `lista.txt` (arquivo, senha e quantidade, separados por tabulação) e rode `PVAULT_REFERENCES=/pasta ./build/tests/tst_transfer references`.
