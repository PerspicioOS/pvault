# Relatório técnico: PVault 0.1.0

> Registro histórico. A revisão seguinte encontrou problemas que este relatório não apontava; veja [RELATORIO-0.1.1.md](RELATORIO-0.1.1.md).

## Ambiente de teste

Ubuntu 25.04 em contêiner, com Qt 6.8.3, OpenSSL 3.4.1, libsodium 1.0.18, zxing-cpp 2.3.0, KeePassXC 2.7.9 e a Perspicio UI 0.1.4 compilada do repositório oficial (tag `v0.1.4`). Tela virtual X11 sem GPU. **Não foi o Debian 13, nem hardware físico.** Os servidores do Debian não são acessíveis do ambiente de desenvolvimento. O Debian 13 tem Qt 6.8, OpenSSL 3.5, zxing-cpp 2.3.0 e KeePassXC 2.7.10.

## Resultados

| Item | Resultado |
|---|---|
| Testes automáticos, 6 conjuntos | Todos passam, também com AddressSanitizer e UndefinedBehaviorSanitizer (sem a verificação de vazamentos) |
| Pacote | O DEB gerado a partir do ZIP limpo instala e funciona; o lintian não aponta problemas |
| Criptografia | Vetores oficiais: NIST, RFC 4226, 4231, 5869, 6238, 7914, 8439 e 9106 |
| KDBX | Cofres do pykeepass e do KeePassXC abertos; cofres do PVault lidos e alterados pelo `keepassxc-cli`, inclusive os códigos TOTP e Steam |
| Arquivo danificado | Um a cada 3 bytes trocado e cortes a cada 7 bytes: sempre erro, nunca conteúdo errado |
| Disco cheio (simulado) | Arquivo e memória ficam como estavam; dá para tentar de novo |
| Conflito com outro programa | Detectado; as duas versões são preservadas |
| Backups | Cifrados, 10 por cofre; recuperam um cofre danificado |
| Importação | 23 arquivos de teste publicados por Aegis, Proton e KeePassXC lidos, além dos feitos com bibliotecas independentes |
| Exportação cifrada | Aegis, Ente, Proton Authenticator e Bitwarden abertos com bibliotecas independentes; a do Aegis também com o script oficial |
| Suspensão e bloqueio de tela | Testados com um systemd-logind simulado num barramento D-Bus próprio |
| Segredos em log e disco | Uso completo da janela: senha mestra, senha e título não aparecem em nenhum arquivo nem mensagem |
| Memória do processo | Com o cofre aberto, a senha mestra não foi encontrada. Um segundo depois de bloquear, nenhuma das senhas e títulos procurados foi encontrada |
| Uso parado, com o Autenticador visível | Sem consumo de CPU mensurável em 5 s |

## Pendências para o Debian 13

- Compilar com `./build-deb.sh` e testar em hardware real, com Plasma, Wayland e desfoque do KWin.
- Limpeza da área de transferência no Wayland e histórico do Klipper. No teste automático o conteúdo expira na origem, mas o comportamento do compositor não foi verificado.
- Suspensão e bloqueio de tela reais.
- Leitor de tela.
- O workflow do GitHub não foi executado. Ele é o mesmo da PStore e da Perspicio UI, só com o nome trocado.

## Limitações desta versão

- Sem auditoria externa de segurança. Veja [SEGURANCA.md](SEGURANCA.md).
- Formatos que não são lidos: [FORMATOS.md](FORMATOS.md#o-que-não-entra).
- Sem preenchimento automático no navegador, digitação automática, leitura de QR Code pela câmera nem sincronização.
- Anexos, histórico e campos extras são preservados. Os campos extras aparecem, mas não podem ser editados; anexos e histórico não aparecem.
- Referências entre campos do KeePass (`{REF:…}`) aparecem como texto.
- Arquivo-chave: usado para abrir cofres existentes; o PVault não cria arquivos-chave.

## Componentes para aprovação visual

Não existem na Perspicio UI 0.1.4 e foram feitos só com os valores do `Theme`: campo de senha com botão de mostrar, área de texto, anel de contagem regressiva, barra de força da senha e linha de informação. Os códigos usam 24 px, valor fora da escala do `Theme`. O ícone do aplicativo também é uma proposta. Os demais controles locais são cópias dos da PStore.
