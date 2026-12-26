# Segurança do PVault

O PVault **não passou por auditoria externa**. Este documento diz o que ele faz e o que não consegue fazer. Para relatar uma falha: [SECURITY.md](../SECURITY.md).

## Proteção do arquivo

- Cofres novos: KDBX 4.0, AES-256-CBC, integridade por HMAC-SHA-256 em blocos, chave por Argon2id v1.3 com 64 MiB e iterações calibradas para cerca de 1 segundo no computador (mínimo 3).
- Cofres existentes mantêm a cifra (AES-256 ou ChaCha20) e a derivação (Argon2id, Argon2d ou AES-KDF) que já tinham.
- Semente, vetor e chave interna são novos a cada gravação. O sal da derivação muda quando a senha muda.
- Nenhuma primitiva criptográfica é implementada no projeto. O formato KDBX, sim: ele é montado sobre a OpenSSL, a libsodium e a libargon2 e conferido contra o KeePassXC e o pykeepass.
- Nada pode vir depois do bloco final do KDBX, e campos repetidos no cabeçalho são recusados.
- Senha mestra muito fraca só é aceita com confirmação. A nota é uma estimativa da libzxcvbn, com um reforço para palavras em português: não reconhece todas as palavras nem o que só um conhecido saberia.

### Limites da derivação de chave

Um arquivo diz quanta memória e tempo gastar para abri-lo. O PVault separa três casos:

| | Memória | Trabalho (Argon2) | AES-KDF |
|---|---|---|---|
| Abre direto | até 1 GiB e metade da memória livre | até 64 GiB preenchidos | até 2 bilhões de voltas |
| Pede confirmação | até 4 GiB e 75% da memória do computador | até 2 TiB | até 100 bilhões |
| Recusa | acima disso | acima disso | acima disso |

A derivação roda fora da linha da interface, mas não pode ser interrompida no meio.

### Permissões

SafeFile exige proprietário atual, modo 0600 e trava do temporário antes de escrever. Pastas de backup e registro precisam ser privadas. O PVault tenta restringir o cofre aberto e sinaliza exposição quando falha. Preferências usam QSettings, com tentativa de restringir permissões. Não guarde segredos nelas.

## Gravação e recuperação

1. A mudança é feita numa cópia em memória.
2. O arquivo novo é montado, aberto de novo e comparado com a cópia.
3. Uma trava na pasta impede que dois PVaults gravem ao mesmo tempo, e o arquivo no disco é conferido: se outro programa o alterou, o PVault pergunta o que fazer.
4. A versão anterior vai para os backups, na primeira mudança depois de abrir o cofre, antes de importar, de trocar a senha e de esvaziar a lixeira.
5. O arquivo é sincronizado antes da publicação. A criação impede substituição. Atualizar um cofre existente exige troca atômica e conferência da versão retirada. Em conflito, o PVault tenta devolver a versão externa e conservar a deslocada. A sincronização da pasta também é verificada. Depois da troca, um erro pode significar persistência incerta.

Restaurar um backup exige a senha que ele tinha. Só depois de abrir por inteiro ele substitui o cofre, com exatamente os bytes conferidos. O cofre substituído vira backup.

### Duas gravações e recuperação

O processo adquire a trava do registro do usuário e as das pastas em ordem estável, uma vez por pasta. Antes de trocar qualquer cofre, guarda backups e publica um registro 0600 em `$XDG_DATA_HOME/pvault-transactions/pair.v1` (por padrão em `~/.local/share`). Contém os dois novos KDBX cifrados e metadados operacionais em claro (caminhos absolutos, tamanhos e hashes). Não inclui senha, chave nem XML aberto. SHA-256 detecta corrupção acidental. Um invasor com acesso de escrita à conta pode falsificar o registro.

A abertura ou gravação seguinte verifica o registro sob trava, inclusive após reiniciar o processo. Se ambos os destinos têm o conteúdo anterior ou o novo, completa apenas os antigos, sincroniza e verifica ambos antes de remover o registro e sincronizar a pasta. A visibilidade nos dois caminhos não é simultânea. Outra conta, outro diretório XDG e outros aplicativos não participam do protocolo.

**Em caso de erro**, mantenha a mesma conta e diretório XDG, feche as sessões e copie os dois cofres, backups, registro e arquivos ocultos `.pvault-*` para um local privado antes de intervir. Reconecte os discos nos mesmos caminhos e reabra. Se houver divergência, registro danificado ou sistema sem suporte, a recuperação pode bloquear outros cofres do mesmo perfil. Não apague o registro nem force a repetição. Compare cópias autenticadas separadamente e reconcilie manualmente com assistência técnica. Após erro na alteração de senha, preserve as duas senhas até verificar a versão gravada.

Temporários ambíguos e arquivos de conflito não são coletados automaticamente. Podem consumir espaço e conter versões antigas, dados de terceiros ou exportações em claro. Verifique-os em ambiente privado. Para durabilidade é necessário que o disco e o sistema de arquivos honrem fsync e que os diretórios e pontos de montagem sejam estáveis.

### Gravação junto com outros programas

- A trava só vale entre PVaults. O KeePassXC e os programas de sincronização não a conhecem; contra eles vale a conferência acima.
- Um programa que escreve **dentro** do arquivo existente, em vez de trocá-lo, pode estar no meio da escrita quando o PVault grava. A escrita dele se perde ou vai para a cópia retirada. O KeePassXC, com “gravação segura” ligada, troca o arquivo.
- Sem suporte à troca atômica, o PVault recusa atualizar o cofre. Falha de trava interrompe a operação. Escritores não cooperativos podem observar a troca antes da conferência, trocar caminhos ou alterar o arquivo depois da verificação.
- O PVault percebe a alteração na hora de gravar; ele não vigia o arquivo nem junta as versões. Se o cofre for bloqueado com a pergunta aberta, a mudança pendente é descartada, com aviso.

### Backups e troca de senha

Os backups são cópias do próprio cofre cifrado: abrem com a senha que ele tinha na época. Trocar a senha **não** recifra os backups antigos: quem souber a senha antiga e tiver um deles lê tudo o que havia até ali. Ao trocar, a opção “Apagar os backups com a senha antiga”, desligada por padrão, remove os que o PVault guardou; cópias feitas por você ou por outro programa continuam existindo. Eles ficam no mesmo disco; copie o cofre para outro lugar também.

Sem a senha não há recuperação. Não existe chave reserva.

## Com o cofre aberto

- A senha mestra não é guardada. A chave derivada fica em memória da libsodium, fora do swap quando o sistema permite, e é zerada ao bloquear.
- As listas não contêm senhas: elas são lidas quando a pessoa pede para ver ou copiar.
- A senha chega como QString. A conversão UTF-8 é copiada para SecureKey e limpa. Buffers selecionados de KDBX têm limpeza também nas saídas por exceção. wipe só sobrescreve a região lógica se o buffer Qt for exclusivo. M_PERTURB é uma medida auxiliar da glibc, sem garantia de limpar blocos retidos em tcache ou cópias Qt/QML.
- Sem despejo de memória (`RLIMIT_CORE`) e sem leitura por outros processos do mesmo usuário (`PR_SET_DUMPABLE`). O resultado das chamadas é conferido; se falharem, há aviso.
- A área de transferência é limpa no prazo escolhido, ao bloquear e ao sair, só se ainda contiver exatamente o que o PVault copiou. A cópia leva a marca que pede ao Klipper para não guardá-la.
- Bloqueio por inatividade **do PVault** (não do computador), suspensão (com inibidor do systemd-logind) e bloqueio de tela. Se o sistema não confirmar uma dessas ligações, Configurações › Segurança diz qual.
- A suspensão espera o fim de uma gravação ou derivação em andamento por até 3,5 segundos. O sistema limita essa espera (5 segundos por padrão); passado o prazo, o computador dorme com o cofre aberto, ele é bloqueado ao acordar e o PVault avisa.
- O texto não salvo de um formulário aberto é descartado.
- Exportar exige a senha do cofre outra vez. A exportação nunca escreve através de um atalho nem por cima de um cofre em uso.
- Só endereços `http` e `https` são abertos. Se o endereço levar usuário, senha ou parâmetros como `token` e `password`, o PVault oferece abrir só o site, sem essa parte. Nomes de parâmetro fora da lista conhecida passam.
- O soquete que traz a janela aberta para a frente só aceita o mesmo usuário, recebe no máximo 8 conexões de 3 segundos e transporta apenas o caminho de um arquivo.

## O que ele não protege

- Um computador já comprometido: programas maliciosos, root ou quem grava o teclado e a tela.
- Campos são limpos em transições da interface, mas isso não apaga necessariamente cópias anteriores no Qt, QML, coletor de lixo, métodos de entrada, servidor gráfico, GPU, memória liberada ou swap. Use swap cifrado.
- O conteúdo dos itens abertos não fica em memória bloqueada contra swap, só a chave.
- Outro programa pode ler a área de transferência enquanto a senha está nela.
- Arquivos exportados sem cifra e os originais importados: apague-os. Em SSD, apagar não garante que os dados sumam.

## Resultado incerto e nova abertura na 0.1.3

Ao receber `Uncertain`, a sessão descarta a fila, o conflito e o estado aberto antes de concluir a operação. Numa gravação dupla, bloqueia os dois cofres. Mudanças enfileiradas não são reaplicadas. A reabertura consulta o registro, confere os arquivos e exige autenticação. Confira os itens e contadores HOTP antes de repetir uma ação. Em caso de mudança de senha, retenha as duas senhas até conseguir reabrir.

Uma falta de memória antes da publicação pode impedir a operação sem mudar o destino. Se a publicação já ocorreu ou a consulta do registro não puder determinar o estado, o programa trata a persistência como incerta. O registro só é removido depois de conferir os dois destinos. A retomada pode exigir mais memória ou espaço em disco. O sistema operacional pode encerrar o processo antes de qualquer tratamento de exceção.

A conversão de arquivos-chave lidos pela sessão usa SecureKey da libsodium. Guardas de escopo reduzem a permanência de dados em transferências, XML de chaves e buffers temporários, incluindo saídas por exceção. Isso não cobre todas as representações internas de JSON, CSV, imagens, Qt, QML ou bibliotecas externas. A limpeza não apaga arquivos exportados.

Os executáveis de teste criam perfis temporários exclusivos em /tmp antes da aplicação Qt. A simulação de reinício passa explicitamente o diretório de dados temporário ao processo de recuperação. Testes interrompidos à força podem deixar diretórios privados em /tmp. Use somente dados sintéticos.
