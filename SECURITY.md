# Política de segurança

## Como relatar uma falha

Use o relato privado do GitHub: no repositório `PerspicioOS/pvault`, aba **Security**, botão **Report a vulnerability**. Só quem mantém o projeto vê o relato.

Se o botão não aparecer, o recurso ainda não foi ligado no repositório. Nesse caso, abra uma issue dizendo apenas que precisa de um canal privado, **sem descrever a falha**.

O projeto não tem, por enquanto, um e-mail de segurança. Qualquer endereço divulgado em outro lugar não é oficial.

Ajuda muito incluir: a versão (`pvault --version`), o sistema, os passos e o efeito. **Nunca envie seu cofre, suas senhas ou chaves 2FA.** Se for preciso um arquivo, faça um cofre de teste com dados inventados.

## Versões com correções

| Versão | Situação |
|---|---|
| 0.1.3 | Recebe correções |
| 0.1.0 a 0.1.2 | Atualize e preserve eventuais temporários para recuperação |

O PVault está no começo do desenvolvimento e **não passou por auditoria profissional**. Não há prazo garantido de resposta nem recompensa.

## O que conta como falha

Entre outras coisas: ler ou alterar um cofre sem a senha, perder dados já gravados, deixar segredos em arquivos ou mensagens, executar código a partir de um arquivo importado, travar o computador com um arquivo malicioso.

Os limites já conhecidos estão em [docs/SEGURANCA.md](docs/SEGURANCA.md). Falhas nas bibliotecas do Debian devem ir para o [Debian](https://www.debian.org/security/) ou para o projeto de origem; avise aqui também se o PVault for afetado.
