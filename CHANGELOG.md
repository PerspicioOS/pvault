# Histórico

## 0.1.3 (26/12/2026)

- PV-036. Uma gravação incerta cancela a fila e bloqueia os cofres afetados até nova abertura.
- PV-037. Falhas de alocação antes e depois de publicar recebem tratamentos distintos. A recuperação mantém o registro enquanto houver etapas pendentes.
- PV-038. Limpeza por escopo de buffers de importação, exportação, derivação e arquivo-chave.
- PV-039. Perfil temporário exclusivo antes da inicialização do Qt nos testes.

Veja as [evidências e limitações](docs/RELATORIO-0.1.3.md).

## 0.1.2 (26/12/2026)

Correções de segurança e integridade PV-006, PV-011 e PV-031 a PV-035. Consulte [o relatório](docs/RELATORIO-0.1.2.md) antes de recuperar uma transação.

## 0.1.1 (25/12/2026)

Correções da revisão preliminar de segurança. Os cofres e arquivos da 0.1.0 continuam abrindo. Tratamento de cada apontamento: [docs/RELATORIO-0.1.1.md](docs/RELATORIO-0.1.1.md).

**Perda de dados**
- Um backup só substitui o cofre depois de abrir por inteiro com a senha que tinha.
- Dois programas gravando ao mesmo tempo não apagam mais o trabalho um do outro.
- A recuperação de importações interrompidas foi revista na 0.1.2.

**Proteção**
- Cofres, backups, exportações e preferências ficam sempre restritos ao usuário.
- Cofres que exigem memória ou tempo fora do comum pedem confirmação; os absurdos são recusados.
- Senhas mestras muito fracas pedem confirmação. A avaliação ficou mais rigorosa.
- Menos cópias de segredos na memória. A alegação anterior de sobrescrita global foi retirada na 0.1.2.
- Avisos em Configurações › Segurança quando uma proteção do sistema não está ativa.
- Endereços com senha ou token embutidos não abrem direto no navegador.

**Importação**
- Limites para imagens, itens, campos e profundidade; CSV torto é recusado com o número da linha.
- Contas do Google Authenticator com parâmetros desconhecidos ficam de fora, com aviso.

**Uso**
- Gravar, importar e restaurar não travam mais a janela.
- Limpar a área de transferência não apaga o que a pessoa copiou depois.

## 0.1.0 (24/12/2026)

Primeira versão. Senhas, códigos 2FA e notas seguras em dois cofres KDBX 4 separados, com importação e exportação dos formatos descritos em [docs/FORMATOS.md](docs/FORMATOS.md).
