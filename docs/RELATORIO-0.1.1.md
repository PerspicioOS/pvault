# Relatório da revisão de segurança: PVault 0.1.1

> Registro histórico. As conclusões sobre PV-006 e PV-011 foram revistas no [relatório da 0.1.2](RELATORIO-0.1.2.md).

Este relatório trata de uma **revisão preliminar**, corrigida e testada por quem desenvolve o programa. Não é uma auditoria profissional, e o PVault não deve ser considerado completamente seguro. Limites conhecidos: [SEGURANCA.md](SEGURANCA.md).

## Resumo

- Os 30 apontamentos foram conferidos na 0.1.0 antes de qualquer correção: **29 confirmados** e **1 confirmado em parte** (PV-010).
- Todos foram tratados. Os mais graves eram os de perda de dados: PV-001, PV-002 e PV-011.
- Uma falha extra apareceu nos testes: textos liberados pelo Qt continuavam legíveis na memória depois de bloquear. Também foi corrigida (PV-006).
- Não houve funcionalidade nova. Aparecem só confirmações, avisos e a senha ao restaurar um backup. Uma opção desligada por padrão, na troca de senha, apaga os backups antigos.

Como foi confirmado: **E** = reproduzido executando a 0.1.0; **L** = visto na leitura do código.

## Integridade dos cofres

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-001** | E. Um backup adulterado substituía o cofre: só o cabeçalho era lido | Restaurar pede a senha do backup, abre o arquivo por inteiro e grava exatamente os bytes conferidos. Senha errada ou qualquer dano: nada muda |
| **PV-002** | E. Quatro processos relataram 240 gravações com sucesso; só **79** itens ficaram no arquivo | Trava entre PVaults, troca atômica com conferência do arquivo retirado e devolução se ele não era o esperado. Mesmo teste: **240 de 240**, conferidos pelo KeePassXC. Limites com outros programas em [SEGURANCA.md](SEGURANCA.md#gravação-junto-com-outros-programas) |
| **PV-003** | E. Um cofre com permissão 0666 continuava assim | 0600 em cofres, backups, exportações e preferências, também ao abrir; 0700 nas pastas. Resultado conferido, com aviso se o disco não aceita |
| **PV-004** | E. 500 voltas de 1 GiB eram aceitas sem aviso | Três níveis: abre, pede confirmação ou recusa. Inclui scrypt e AES-KDF. Tudo fora da linha da interface |
| **PV-005** | E. Dados depois do bloco final eram ignorados | Recusados. Também sobras depois do conteúdo compactado e campos repetidos no cabeçalho |

## Proteção de memória

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-006** | L. Senhas passavam como texto comum por várias camadas; a exportação as deixava em propriedades do QML | Senhas vão direto para memória protegida. Senhas, notas, chaves 2FA e buffers da cifra são zerados pela última cópia. A memória liberada pelo processo, inclusive por Qt e QML, é sobrescrita |
| **PV-007** | L. Resultado de `prctl` e `setrlimit` ignorado | Resultado conferido e estado relido do núcleo. Falha vira aviso em Configurações › Segurança |

**Correção ao relatório da 0.1.0:** ele dizia que nenhum segredo procurado foi encontrado na memória depois de bloquear. Nesta revisão, uma versão de trabalho ainda sem a sobrescrita manteve 2 cópias da senha mestra e 1 da senha de um item. O resultado dependia do momento da medição. Com a correção, a mesma medição não encontrou nenhuma, logo após bloquear e 5 segundos depois.

## Importação e exportação

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-008** | L. Leitura, QR Code, gravação e restauração na linha da interface | Tudo em segundo plano, em fila e na ordem. Bloquear ou fechar espera a gravação terminar. Com 10.000 itens, a maior pausa medida na interface foi de 64 ms |
| **PV-009** | L. A imagem copiada era decodificada sem conferência | Tamanho e dimensões conferidos nos bytes originais, antes de decodificar |
| **PV-010** | E, em parte. O limite declarado era de 100 megapixels, mas o Qt já barrava perto de 67 | 32 MiB, 8192 pixels de lado, 36 megapixels, 20 imagens por vez, 16 códigos por imagem. Só formatos de pixels |
| **PV-011** | L. Se o segundo cofre falhava, o primeiro já estava gravado | Os dois cofres mudam juntos ou nenhum muda. Vale também para mover um código entre cofres. A comparação de repetidos ficou completa e ignora o contador do HOTP |
| **PV-012** | E. 200 mil registros eram aceitos | 50.000 itens, 500 campos, 64 colunas, 40 níveis de JSON e 1 milhão de caracteres por texto |
| **PV-013** | E. Linhas com colunas a mais ou a menos eram aceitas, podendo pôr a senha no campo errado | Recusadas com o número da linha, sem mostrar o conteúdo. Também aspas inconsistentes e colunas repetidas |
| **PV-014** | L. Nenhum aviso | Os dados saem exatos, porque alterá-los estragaria a migração. O PVault conta os valores que virariam fórmula e avisa para não abrir o arquivo numa planilha. **É aviso, não bloqueio** |

## Senhas e autenticador

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-015** | E. Com 4 caracteres: informava 25,7 bits; o certo é 21,9 | Conta exata, que desconta as senhas sem todos os grupos escolhidos |
| **PV-016** | E. “Password123!” e “Brasil2026!” passavam como razoáveis | Avaliação pela libzxcvbn (pacote do Debian), com reforço para português. Senha “muito fraca” só com confirmação, ao criar e ao trocar |
| **PV-017** | E. O contador voltava a zero | Limite no maior valor que todos os formatos representam; no limite, recusa e avisa. Um clique duplo também não gasta mais dois códigos |
| **PV-018** | E. Preenchimento errado e comprimentos impossíveis eram aceitos | Recusados. Bits que sobram são aceitos, porque há serviços que os geram, mas uma chave digitada assim pede confirmação |
| **PV-019** | E. Valor desconhecido de dígitos virava 6 em silêncio | A conta fica de fora, com aviso. Tipo de campo errado, versão ou numeração de partes inválidas: arquivo recusado. Campos ausentes seguem o padrão do formato |
| **PV-020** | E. 4 dígitos era o mínimo geral | Mínimo de 6. Com 4 ou 5, só o que já existe no cofre, o que vem de outro aplicativo (com aviso) ou um endereço `otpauth` colado e confirmado |

## Bloqueio e área de transferência

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-021** | L. Resultado das ligações ignorado; qualquer programa podia simular o bloqueio de tela | Ligações conferidas e refeitas se o serviço reiniciar. O sinal só vale do dono do nome no barramento |
| **PV-022** | L. Falha do inibidor passava em silêncio, e ele era solto mesmo com o bloqueio pendente | Falha vira aviso. O inibidor só é solto depois de bloquear, com limite de 3,5 s |
| **PV-023** | E, em X11. Um texto copiado dentro da própria janela era apagado | Só limpa se o conteúdo ainda for exatamente o objeto que o PVault pôs lá |

## Dependências e distribuição

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-024** | L. Inventário parcial | [THIRD-PARTY-LICENSES.md](../THIRD-PARTY-LICENSES.md), conferido nos arquivos de direitos autorais dos pacotes e instalado com o programa |
| **PV-025** | L. Não havia | `tools/sbom.py` gera SPDX 2.3; `tools/check-vulnerabilities.sh` consulta o rastreador do Debian. O workflow roda os dois a cada compilação e uma vez por semana, e falha se houver correção pendente |
| **PV-026** | L. Imagem fixada só pelo nome | Digest em `ci/Dockerfile`, conferido no repositório oficial de imagens do Docker. O Dependabot propõe trocas, e o workflow aplica as atualizações do Debian antes de compilar |
| **PV-027** | L. Não havia | [SECURITY.md](../SECURITY.md), pelo relato privado do GitHub. **Você precisa ligar esse recurso no repositório** (nas configurações de segurança do projeto no GitHub). Nenhum e-mail foi inventado |

## Privacidade

| | Na 0.1.0 | Tratamento na 0.1.1 |
|---|---|---|
| **PV-028** | E. Uma segunda instância tomava o soquete da que estava aberta | Só quem tem a trava remove um soquete que sobrou. Sem pasta privada do usuário, o soquete não é criado em `/tmp` aberto |
| **PV-029** | E. 200 conexões mudas ficavam abertas | No máximo 8, por 3 segundos e 64 KiB, só do mesmo usuário |
| **PV-030** | L. Endereços com senha abriam no navegador | Não abrem direto: o PVault oferece abrir só o site, sem a parte secreta. Ao copiar, valem como segredo; na lista, só o site aparece |

## Verificações adicionais

| Item | Resultado |
|---|---|
| Backups antigos depois de trocar a senha | Continuam abrindo com a senha antiga, e só com ela. O diálogo avisa e oferece apagá-los |
| Exportações em texto claro | 0600 desde a criação; aviso se o disco não aceita permissões; a senha do cofre é pedida de novo |
| Arquivos temporários | Sem nome no disco onde há suporte; senão, 0600 e nome imprevisível. Sobras de uma queda são recolhidas na gravação seguinte |
| Atalhos (links simbólicos) | A exportação troca o atalho e nunca escreve no destino dele. O cofre aberto por atalho continua funcionando. FIFO, pasta e atalho quebrado são recusados |
| Falhas de gravação | Disco cheio simulado: arquivo, memória e backups intactos, e a tentativa seguinte funciona. Processo morto 12 vezes durante gravações: o cofre sempre abriu, com tudo o que havia sido confirmado |

## Testes executados

Ambiente: Ubuntu 25.04 em contêiner, Qt 6.8.3, KeePassXC 2.7.9, Perspicio UI 0.1.4 oficial, tela virtual X11.

| Teste | Resultado |
|---|---|
| Testes automáticos: 7 conjuntos (os 6 da 0.1.0 e `tst_security`, com 41 casos novos) | Todos passam |
| Os mesmos com AddressSanitizer e UndefinedBehaviorSanitizer | Sem erros. A varredura de memória não se aplica nesse modo, que troca o alocador; vazamentos não foram verificados |
| KeePassXC nos dois sentidos | Passa |
| Proton Authenticator: importação dos arquivos oficiais e exportação, aberta e cifrada, conferida com bibliotecas independentes | Passa |
| 23 arquivos de teste publicados por Aegis, Proton e KeePassXC | Todos lidos |
| Exportação cifrada do Aegis no script oficial dele | Abre |
| Pacote gerado a partir do ZIP, instalado por cima da 0.1.0 | Compila, testa, instala e abre os cofres da 0.1.0; lintian sem apontamentos |
| Uso da janela: criar, desbloquear, salvar, restaurar, trocar senha, avisos | Conferido em capturas de tela |

**Mudanças nos testes antigos.** Nenhum foi removido e nenhuma verificação foi afrouxada. Foram adaptados onde o comportamento mudou de propósito:

- esperam o fim de operações que passaram a ser assíncronas;
- informam a senha ao restaurar e confirmam as senhas fracas que usam;
- o serviço de tela simulado registra o próprio nome no barramento;
- o teste da janela espera 150 ms pelo leiaute antes de clicar.

## Limitações restantes

- **Não testado no Debian 13, em hardware real, no Plasma nem no Wayland.** Suspensão e bloqueio de tela foram testados com serviços simulados. No Wayland, a limpeza da área de transferência depende do compositor.
- **O workflow não foi executado**, nem a consulta ao rastreador de falhas do Debian: o ambiente não tem acesso aos servidores. O SBOM foi gerado e conferido aqui, com 177 componentes.
- A trava de gravação não vale para outros programas. Quem escreve dentro do arquivo, em vez de trocá-lo, ainda pode perder a própria mudança.
- Uma derivação de chave em andamento não pode ser cancelada.
- Os segredos à mostra, ou num formulário aberto, ficam na memória do QML até bloquear.
- Receber uma imagem da área de transferência ainda ocupa a interface até os bytes chegarem; o Qt não oferece outro caminho.
- A avaliação de senhas é uma estimativa e não conhece todas as palavras em português.
- A lista de parâmetros secretos em endereços cobre os nomes comuns, não todos.
- Um cofre que você deixou aberto a um grupo de usuários de propósito passa a ser só seu ao ser aberto.
- As limitações de formatos da 0.1.0 continuam: [FORMATOS.md](FORMATOS.md).
