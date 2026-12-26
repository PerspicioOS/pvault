# PVault 0.1.3 — segurança e integridade

**Parecer para decisão de lançamento.** Candidato a homologação interna no Debian 13. Recomendo manter a publicação geral e o uso como única cópia de segredos reais suspensos até validar o pacote oficial em ambiente limpo. Há evidência local das correções nos cenários abaixo. A instalação com resolução real de dependências e a resistência a falhas físicas permanecem em aberto.

A base foi o ZIP 0.1.2 de SHA-256 `0561b8fdffc60a0ab68df649895c3bc82ce75ceabea737bf32f55813e15fd80b`. As constatações iniciais são de revisão estática. Os testes novos foram executados na versão modificada. A interface QML, os formatos de cofre e o algoritmo de recuperação por reaplicação das versões cifradas permanecem os da versão anterior.

## PV-036 — sessão após resultado incerto

**Confirmação.** Na 0.1.2, Session::next concluía a operação e chamava settle mesmo após Uncertain. O manipulador de changeBoth liberava as duas reservas sem invalidar as sessões. A próxima alteração podia partir de um documento em memória desatualizado.

**Mudança.** Em `src/app/session.cpp` e `session.h`, o resultado incerto provoca lockNow antes de liberar a sessão. A fila e os conflitos perdem validade, as conclusões pendentes recebem falha e os cofres envolvidos são bloqueados. Um contador de bloqueios impede a retomada tardia de uma operação dupla que esperava o sinal idle de uma sessão anterior. Para editar novamente é necessário reabrir, passar pela verificação do registro e autenticar o conteúdo do disco.

**Evidência.** TestSecurity::uncertainQueue injeta uma exceção na fila entre alterações, confere cancelamento, ausência de edição até a reabertura e preservação da primeira gravação. uncertainPair força EIO na sincronização após uma troca real, com outra edição na fila. Verifica bloqueio de ambos, registro pendente, recuperação na reabertura e exatamente um item por destino.

**Limites.** Uma publicação pode ter ocorrido apesar do erro. Confirme os dados antes de repetir a ação. Não há garantia de atomicidade simultânea para observadores externos. A correção não pode revogar cópias já entregues a outro processo.

## PV-037 — falta de memória durante a persistência

**Confirmação.** O diário tratava PError, mas deixava escapar std::bad_alloc. Session::execute convertia qualquer falta de memória em erro genérico. Ainda havia materialização da lista de entradas e cópia da chave após a gravação.

**Mudança.** `src/core/error.h` fornece mensagens literais de emergência. Em `src/core/safefile.{cpp,h}` a publicação do nome define a fronteira entre falha anterior e resultado incerto. `src/core/vaultfile.{cpp,h}` trata exceções durante a preparação, a consulta e a aplicação do registro. Se não for possível descartar uma transação já iniciada, o tratamento é conservador. Só se remove o registro após verificar os dois destinos. A sincronização final usa o descritor já aberto da pasta. A adoção transfere a chave. `src/app/session.cpp` prepara resultados e listas antes da escrita quando possível e distingue falhas posteriores.

**Evidência.** Integrity::allocation injeta std::bad_alloc em chamadas interceptadas de sincronização. Antes da publicação, os dois arquivos mantêm os bytes antigos e não há registro. Depois da primeira troca, o primeiro arquivo contém os bytes novos, o segundo mantém os antigos e há um registro. Outra falha durante a recuperação conserva o registro byte a byte. A tentativa seguinte completa a dupla. Os testes recovery continuam cobrindo reinício por novo executável, corrupção, alteração externa e reaplicação idempotente.

**Limites.** Exceções injetadas não reproduzem esgotamento global de memória. O kernel pode matar o processo. Qt, a entrega de eventos, bibliotecas externas e o mecanismo de exceções também podem falhar sem recuperação. Após verificar os dois destinos e remover o registro, uma falha na sincronização final ainda deixa incerteza sobre a persistência da remoção.

## PV-038 — limpeza nos caminhos de erro

**Confirmação.** A exportação em application.cpp e decifrações de importação executavam wipe depois de operações que podiam lançar exceção. O arquivo-chave era capturado em QByteArray pela sessão. Havia intermediários XML, CSV e ZIP sem guardas de saída.

**Mudança.** Em `src/app/application.cpp`, `importer.cpp` e `session.{cpp,h}`, os buffers de exportação, entrada, sondagem e chave recebem limpeza por escopo ou transferência para SecureKey. Em `src/core/transfer/`, foram alterados `transfer.{cpp,h}`, `csv.cpp`, `readpasswords.cpp`, `readauthenticators.cpp` e `write.cpp`. Há limpeza na destruição de Source e em buffers temporários de leitura, derivação, decifração e serialização. `src/core/kdbx/kdbx.cpp`, `crypto/crypto.cpp` e `safefile.cpp` cobrem conversões de chaves, saídas parciais e exceções. Não foi criado alocador.

**Evidência.** Integrity::eraseOnException observa sodium_memzero no descarte de uma fonte de importação durante exceção e na rejeição de uma chave XML com hash incorreto. exportFailure identifica o JSON em claro de uma exportação Bitwarden no ponto de cifração, força falha de EVP_EncryptUpdate e verifica os bytes zerados no mesmo endereço antes de liberar. O teste secrets e a busca de sentinelas secretsLeaveMemory complementam essas observações.

**Limites.** A limpeza alcança buffers controlados e exclusivos. Não comprova limpeza de aliases, espaço excedente, realocações antigas, modelos JSON, objetos de interface, imagens, cópias de bibliotecas, swap ou arquivos exportados. A busca em memória não cobre todas as representações possíveis.

## PV-039 — isolamento antes do Qt

**Confirmação.** A configuração do CTest previa plataforma e localidade. Algumas suítes substituíam apenas parte das variáveis XDG e o fluxo Debian trocava HOME, o que não neutraliza XDG_DATA_HOME preexistente. O diário podia consultar o perfil do usuário.

**Mudança.** `tests/common.h`, incluído pelos oito executáveis de teste e pelo auxiliar writer, cria uma raiz temporária exclusiva e subpastas privadas para HOME, XDG_DATA_HOME, XDG_CONFIG_HOME, XDG_RUNTIME_DIR, cache, estado e TMPDIR antes da aplicação Qt. Falha ao preparar o ambiente aborta o teste. A simulação de reinício recebe explicitamente o diretório de dados temporário do teste. Os testes novos e os interceptadores de falhas ficam em `tests/tst_integrity.cpp`, `tests/tst_security.cpp` e `tests/CMakeLists.txt`. As opções de ligação de teste não são usadas pelo aplicativo.

**Evidência.** Integrity::profile verifica caminhos distintos, propriedade privada e o diretório efetivo de dados indicado pelo Qt. Ambas as execuções completas partiram de perfis externos temporários contendo um pair.v1 sentinela inválido. O conteúdo do sentinela permaneceu intacto. O teste recovery confirma o acesso intencional do processo de recuperação ao diário temporário.

**Limites.** Isolamento de diretórios não constitui sandbox do sistema operacional. Processos mortos à força podem deixar diretórios em /tmp. Use dados sintéticos. A sessão gráfica real não participou dos testes.

## Compilação e evidências

Debian 13 amd64, GCC 14.2, C++17, Qt 6.8.2, Perspicio.UI 0.1.4, KeePassXC CLI 2.7.10, CMake 3.31.6 e Ninja. Dependências ausentes no sistema foram extraídas em prefixo local. Compilação normal sem tipo de otimização explícito e segunda compilação com ASan e UBSan simultâneos. Exemplos de reprodução em ambiente com dependências disponíveis

```sh
cmake -S . -B build -G Ninja
cmake --build build
dbus-run-session -- ctest --test-dir build -j2 --output-on-failure
cmake -S . -B san -G Ninja -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DCMAKE_EXE_LINKER_FLAGS=-no-pie
cmake --build san
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 dbus-run-session -- ctest --test-dir san -j2 --output-on-failure
```

Os testes novos usam interceptadores com --wrap apenas nos executáveis de testes. As rotinas de produção não possuem variáveis de ambiente de injeção de falha. As execuções anteriores à conclusão das edições incluíram erros de compilação e ligação por revisão parcial de assinaturas, opções de ligação e metadados moc desatualizados. Os resultados abaixo correspondem aos executáveis recompilados com os casos novos enumerados.

| Execução | Suítes CTest | QtTest aprovados | Falhas | Ignorados |
|---|---:|---:|---:|---:|
| [Normal](evidencias-0.1.3/normal.txt) | 8/8 | 169 | 0 | 1 |
| [ASan e UBSan](evidencias-0.1.3/sanitizadores.txt) | 8/8 | 168 | 0 | 2 |

Os totais incluem inicialização, encerramento e casos parametrizados. Os seis casos novos passaram nas duas configurações. As oito suítes são crypto, kdbx, vault, otp, transfer, app, security e integrity. Interoperabilidade confirmada nas amostras de keepassxcReadsOurs, weReadKeepassxc e keepassxcCsv. Não houve diagnóstico de ASan ou UBSan nas rodadas finais. As bibliotecas externas não foram reinstrumentadas.

**Fora da cobertura.** TestTransfer::references requer o conjunto externo PVAULT_REFERENCES, ausente nas duas rodadas. A busca em memória de TestSecurity::secretsLeaveMemory é desativada sob ASan e passou na compilação normal. LeakSanitizer foi desativado. A interface foi exercitada em modo offscreen, com avisos de mouse em janela de tamanho zero e plugin KWindowSystem indisponível. Não houve validação manual de desktop, teste físico de energia, reinicialização do sistema, exaustão real de RAM ou verificação de todas as opções de montagem. O caso de restauração com arquivo-chave foi revisto para permitir tentativa só com a senha em falha de leitura, sem simular especificamente falta de memória nessa tela.

## Debian, SBOM e arquivos de distribuição

A versão foi atualizada em CMakeLists.txt, debian/changelog, docs/pvault.1 e data/org.perspicioos.pvault.metainfo.xml. Atualizados CHANGELOG.md, README.md, SECURITY.md, THIRD-PARTY-LICENSES.md, docs/SEGURANCA.md, debian/docs, os exemplos em tools/sbom.py e o [inventário SPDX 2.3](pvault-source.spdx.json). O inventário identifica o PVault e 25 componentes diretos do ambiente de execução. Não representa o fechamento transitivo do .deb oficial.

O pacote-fonte nativo foi verificado com dpkg-source. Para verificar o binário local, usei instalação CMake em área temporária, dpkg-shlibdeps, dpkg-gencontrol e dpkg-deb. As declarações shlibs de libargon2 e libzxcvbn vieram dos pacotes Debian extraídos. A instalação direta do .deb com proprietário root falhou por falta de permissão para atribuir UID/GID. A tentativa com fakeroot também falhou. Na raiz temporária isolada, instalei uma variante com o UID/GID local e conferi a igualdade do conteúdo dos arquivos das duas variantes, as somas de verificação, o estado do dpkg e a saída de pvault --version. Foram necessárias as opções --force-not-root e --force-depends, pois a raiz de teste não continha um Debian completo. As bibliotecas foram fornecidas pelo sistema hospedeiro e pelo prefixo local. Essa verificação não confirma que o APT resolverá as dependências nem que o pacote oficial instalará sem privilégios administrativos.

O ambiente não tinha debhelper nem todas as dependências registradas pelo dpkg. O build oficial por dpkg-buildpackage e a instalação limpa por APT continuam pendentes. Também faltam a varredura do binário oficial, a geração de seu SBOM transitivo e as atestações de origem. O workflow do GitHub Actions, os scripts de build e debian/rules foram comparados com a 0.1.2 e permaneceram idênticos. Não houve publicação ou modificação remota.

**Critério para liberação.** Reexecutar o workflow preservado em Debian 13 limpo, instalar o .deb resultante sem forçar dependências e validar abertura, edição, bloqueio e retomada no desktop com dois cofres descartáveis. Antes de migrar dados reais, mantenha backups autenticados separados e preserve eventuais registros e arquivos de conflito.
