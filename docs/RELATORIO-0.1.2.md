# PVault 0.1.2 — revisão de segurança e integridade

Base recebida em ZIP, SHA-256 `4730106c357350d7199a8fd0339ac8ebf9e558e0bceaa0c6f2d4868680235948`. Revisão estática da 0.1.1 e testes locais da árvore modificada. Esta revisão não certifica ausência de falhas. Nenhum repositório remoto foi alterado.

## Constatações e correções

### PV-006 — limpeza seletiva

A 0.1.1 chamava mallopt(M_PERTURB) em hardening.cpp. A aceitação do ajuste não prova sobrescrita de todos os blocos. O código já usava sodium_malloc, sodium_free e wipe limitado a buffers Qt exclusivos. Não havia evidência de limpeza global do Qt ou QML. Não foi analisado um binário independente da 0.1.1.

Em `src/core/crypto/secret.{cpp,h}`, `src/core/kdbx/kdbx.cpp` e `src/core/safefile.cpp`, guardas de escopo limpam a origem de SecureKey::take, partes da chave composta, conteúdo decifrado, XML, chaves internas e bloco de leitura, inclusive em exceções. `qml/controls/SecretField.qml` limpa o campo na destruição e `qml/dialogs/ImportDialog.qml` ao sair da etapa de senha. `src/app/hardening.{cpp,h}` delimita o papel da glibc. Sem alocador novo.

**Evidência.** Integrity::secrets observa a memória imediatamente após sodium_memzero, antes da liberação, e verifica aliases Qt e transferência de propriedade. TestSecurity::secretsLeaveMemory procura sentinelas UTF-8 e UTF-16 em regiões graváveis na compilação normal. processProtection exercita as proteções do processo. Os testes passaram para essas amostras. Não cobrem todas as cópias, realocações, caches, swap, buffers gráficos ou tempo de coleta do QML.

### PV-011 — recuperação da operação dupla

Em `src/core/vaultfile.cpp`, writeBoth gravava A e depois B com travas separadas. O desfazimento só ocorria com o processo vivo. A nova implementação em `vaultfile.{cpp,h}` trava o registro privado e as pastas em ordem estável, unifica pastas iguais, recusa destinos idênticos, confere as versões e faz backups. Publica o registro antes da primeira troca. A recuperação valida tamanho, soma de verificação, caminhos e ambos os estados. Completa os destinos antigos e aceita os novos sem reaplicá-los. Só remove o registro depois de conferir ambos. `src/app/session.cpp` deixa de assegurar que nada mudou em caso de falha.

O registro contém os novos KDBX cifrados e metadados em claro de localização, tamanho e integridade. Não contém o texto decifrado dos itens nem chaves. O hash não autentica o registro contra o próprio usuário. O perfil XDG deve ser privado, persistente e compartilhado pelos processos cooperativos. Há custo adicional de memória e disco. Uma pendência pode impedir a abertura de outros cofres desse perfil. Em divergência, preserve todas as versões e siga [SEGURANCA.md](SEGURANCA.md). Não há visibilidade simultânea em dois caminhos.

**Evidência.** recovery encerra o escritor antes da primeira troca e entre as trocas. Um novo executável reabre o segundo cofre. Compara ambos byte a byte, simula reaparecimento do registro concluído e cobre registro truncado e intervenção externa. oppositeOrder disputa a mesma dupla em ordem inversa. importIsAllOrNothing, moveCodeIsAllOrNothing e concurrentProcessesLoseNothing cobrem fluxos existentes. Nenhuma queda elétrica real foi provocada.

### PV-031 — sincronização e incerteza

O fsync do arquivo era conferido. Os de diretório não eram. `src/core/safefile.{cpp,h}`, `error.h`, `vaultfile.cpp` e `src/app/session.cpp` distinguem falha antes de publicar de PError::Uncertain após a troca ou com registro pendente. Isso inclui avisos de restauração e troca de senha. Integrity::io injeta EIO no arquivo e na pasta e compara o destino anterior ou novo. A prova cobre retornos das chamadas, sem garantia sobre caches de hardware ou persistência de toda a árvore de diretórios.

### PV-032 — falhas ao devolver versões

Em `src/core/safefile.cpp` a segunda troca e a renomeação de preservação ignoravam os retornos. Agora cada retorno é verificado. Se a devolução falhar, conserva-se o nome temporário e sinaliza-se incerteza. Se funcionar, a versão deslocada recebe sufixo .conflito sem substituir outro arquivo. Integrity::conflicts injeta falhas nas duas chamadas e confere os dois conteúdos após outra gravação. Escritores externos ainda podem mudar ou apagar nomes por conta própria.

### PV-033 — substituição condicionada

Em `src/core/safefile.{cpp,h}` a falta de RENAME_EXCHANGE levava a uma comparação seguida de renameat. A atualização condicionada agora falha sem usar esse caminho. Criação exclusiva e exportação com substituição explícita mantêm semânticas próprias. Integrity::io força a falha da troca e confere o conteúdo antigo. foreignProgramIsNotOverwritten exercita um escritor sem trava. Sistemas sem suporte podem recusar atualizações. Não há proteção absoluta contra escritas no mesmo inode ou mudanças externas de caminho.

### PV-034 — permissões e travas

A 0.1.1 ignorava flock e fchmod do temporário e admitia prosseguir sem trava de diretório. `src/core/safefile.{cpp,h}` verifica os retornos, o dono e o modo antes do primeiro byte, confere o inode após restringir permissões e interrompe a gravação se não adquirir a trava. `src/core/vaultfile.cpp` exige pasta privada de backups. `src/app/settings.cpp` avisa no log se a restrição de preferências falhar. `src/app/singleinstance.cpp` verifica tipo, dono, número de ligações e modo do arquivo de trava. Integrity::io força falhas de flock e fchmod. sensitiveFilesArePrivate, localSocket e oppositeOrder cobrem permissões e concorrência. Não se testaram todos os sistemas remotos, ACLs ou cada erro de QSettings.

### PV-035 — temporários recuperáveis

removeStale em `src/core/safefile.cpp` removia por prefixo, dono e disponibilidade da trava. Essas propriedades não distinguem uma sobra descartável da única versão retirada por troca. A varredura foi removida. A limpeza automática se limita a temporários conhecidos da operação atual. Arquivos abandonados podem ocupar espaço ou conter material sensível, inclusive exportações em claro.

Na primeira execução com sanitizadores, três asserções da suíte anterior falharam por exigirem ausência de sobras em foreignProgramIsNotOverwritten, killedWhileSaving e staleTemporaryIsRemoved. A última recebeu o nome ambiguousTemporaryIsPreserved. Em `tests/tst_security.cpp`, as três agora verificam a preservação dos bytes relevantes, mantendo a conferência dos dados confirmados e a disputa com escritor externo. O teste novo também cobre falha de renomeação seguida de outra gravação.

## Execução e limites das evidências

Debian 13 amd64, GCC 14.2, C++17, CMake 3.31.6, Ninja, Qt 6.8.2, Perspicio.UI 0.1.4 e KeePassXC CLI 2.7.10. Dependências de desenvolvimento extraídas em prefixo local. Interface offscreen, renderização por software e barramento D-Bus local. As sete suítes anteriores e a nova foram compiladas e executadas. `tests/CMakeLists.txt` limita a interceptação de chamadas por GNU ld ao novo executável `tests/tst_integrity.cpp`. Nenhum gancho de falha no aplicativo.

| Execução final | CTest | QtTest aprovados | Falhas | Pulados | Tempo real |
|---|---:|---:|---:|---:|---:|
| Normal | 8/8 | 163 | 0 | 1 | 61,62 s |
| ASan + UBSan | 8/8 | 162 | 0 | 2 | 55,09 s |

Os totais QtTest incluem inicialização e encerramento. As listas por caso estão em [normal.txt](evidencias-0.1.2/normal.txt) e [sanitizadores.txt](evidencias-0.1.2/sanitizadores.txt). keepassxcReadsOurs, weReadKeepassxc e keepassxcCsv passaram. Nenhum diagnóstico dos dois sanitizadores nas execuções finais. Bibliotecas de sistema não foram reinstrumentadas. LeakSanitizer ficou desligado. A inspeção em /proc foi pulada pelo próprio teste sob ASan e passou na execução normal. TestTransfer::references foi pulado em ambas por falta do conjunto opcional externo PVAULT_REFERENCES. Os arquivos de referência incluídos no ZIP foram usados pelos demais casos.

O ambiente sem tela registrou avisos de evento do mouse fora da janela e de plugin do KWindowSystem. Não houve teste manual em desktop real, reinicialização do sistema operacional, corte de energia, validação de todos os sistemas de arquivos, análise de vazamentos ou teste exaustivo de corridas. As interrupções usam saída abrupta do escritor e nova execução do programa de testes para reabrir o cofre.

Com as dependências instaladas e diretórios de teste isolados, a sequência equivalente é

```sh
cmake -S . -B build -G Ninja
cmake --build build
dbus-run-session -- ctest --test-dir build -j2 --output-on-failure
cmake -S . -B san -G Ninja -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DCMAKE_EXE_LINKER_FLAGS=-no-pie
cmake --build san
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 dbus-run-session -- ctest --test-dir san -j2 --output-on-failure
```

## Distribuição

Versão em CMakeLists.txt, debian/changelog, docs/pvault.1 e data/org.perspicioos.pvault.metainfo.xml. debian/docs inclui orientações, relatório e SBOM. Atualizados README.md, CHANGELOG.md, SECURITY.md, THIRD-PARTY-LICENSES.md, docs/SEGURANCA.md, ressalva histórica em docs/RELATORIO-0.1.1.md e exemplos em tools/sbom.py. O inventário [SPDX 2.3](pvault-source.spdx.json) abrange PVault e 25 dependências diretas de execução identificadas no ambiente de teste. O JSON e as referências de componentes foram conferidos localmente. A lista transitiva do binário depende do .deb final.

Instalação CMake em diretório temporário e pvault --version confirmaram 0.1.2. dpkg-parsechangelog também indicou 0.1.2. dpkg-source -b gerou o pacote-fonte nativo (.dsc e .tar.xz). O ambiente não registra no dpkg as dependências extraídas localmente e não possui debhelper. Não foi gerado nem instalado um .deb oficial. O workflow .github/workflows/build.yml, build.sh, build-deb.sh e debian/rules permanecem iguais aos originais. Não foram executados o pipeline remoto, a varredura do pacote binário, a emissão de proveniência ou a atestação do SBOM. Não houve publicação.
