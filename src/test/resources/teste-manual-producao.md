# Teste manual dos JARs em produção

Roteiro para validar manualmente, contra o proxy corporativo **real**, os três
artefatos gerados por `mvn package`. Isso complementa (não substitui) a suíte
automatizada (`mvn test`), que roda só contra fixtures locais/sintéticas — os
passos aqui são os únicos que realmente batem num proxy NTLM de produção.

> Sensível: os comandos abaixo usam `--pass` (senha em texto claro na linha de
> comando). Prefira rodar num terminal que não fique em histórico
> compartilhado, e nunca cole a senha em ticket/chat/log. Quando possível,
> prefira `--hash` (o `PassNTLMv2` do seu `cntlm.ini`) em vez de `--pass`.

## 0. Preparação

```bash
mvn -DskipTests package
ls target/*.jar
```

Devem aparecer três jars executáveis (cada um roda com `java -jar`, sem
precisar de `-cp` nem informar a classe principal):

| Jar | Ferramenta | Papel |
| --- | --- | --- |
| `FamNTLM2-1.0-SNAPSHOT.jar` | `ProxyServer` (via `FamNTLM2`) | proxy HTTP/HTTPS forward, uso contínuo |
| `FamNTLM2-1.0-SNAPSHOT-ntlm-debugger.jar` | `NtlmDebugger` | handshake NTLM avulso contra o proxy, com relatório detalhado |
| `FamNTLM2-1.0-SNAPSHOT-hash-validator.jar` | `HashValidator` | valida se o hash do `cntlm.ini` bate com usuário/senha e autentica de fato |

Tenha em mãos, do ambiente de produção:
- host:porta do proxy corporativo (`--proxy host:porta` / `--config` com
  `Proxy` no `.ini`);
- usuário e domínio (`DOMAIN\usuario`);
- senha em texto claro **ou** o `PassNTLMv2` já calculado (hex) de um
  `cntlm.ini` existente;
- uma URL HTTP simples para usar de alvo dos testes (ex.:
  `http://example.com` — evite usar um alvo interno sensível nesse teste).

> **Atenção ao backslash em `DOMAIN\usuario`:** em bash/zsh, um `\` fora de
> aspas é removido pelo shell antes de chegar ao Java (`DOMAIN\usuario` vira
> `DOMAINusuario`!). Sempre use aspas simples: `--user 'DOMAIN\usuario'`. No
> PowerShell, aspas duplas já bastam (`--user "DOMAIN\usuario"`), pois `\` não
> é caractere de escape lá. Os exemplos abaixo já usam aspas simples
> (sintaxe bash) — troque por aspas duplas se estiver no PowerShell.

## 1. `NtlmDebugger` — handshake NTLM avulso

É o teste mais direto: não depende do `ProxyServer` nem de um `cntlm.ini`,
conecta direto no proxy corporativo.

```bash
java -jar target/FamNTLM2-1.0-SNAPSHOT-ntlm-debugger.jar \
  --proxy PROXY_HOST:PROXY_PORTA \
  --user 'DOMAIN\usuario' \
  --pass 'SENHA' \
  --target http://example.com \
  --verbose
```

Roteiro:

- [ ] Sem `--verbose`, roda e imprime: banner, resposta ao NEGOTIATE (deve ser
      `407` com `Proxy-Authenticate: NTLM <base64>`), o `CHALLENGE_MESSAGE`
      decodificado (flags, `ServerChallenge`, `TargetName`, `TargetInfo`) e o
      resultado final.
- [ ] **Resultado final esperado num proxy que aceita a credencial:** um
      status HTTP de sucesso do lado do proxy — normalmente `200` (ou o
      status da resposta do site de destino, repassada pelo proxy). Qualquer
      coisa diferente de `407` na segunda resposta já indica que o proxy
      aceitou (ou pelo menos processou) a autenticação.
- [ ] **Se a credencial estiver errada:** a segunda resposta continua `407`
      (proxy recusou a AUTHENTICATE) — nesse caso o `NtlmDebugger` não trata
      isso como erro de execução, só imprime o resultado; confira o status
      line na seção "Resultado final".
- [ ] Repita com `--verbose` e confira o dump hex+ascii das duas requisições
      enviadas e das duas respostas recebidas — usado para comparar bytes com
      uma captura de rede (Wireshark/tcpdump) se algo parecer errado.
- [ ] Repita trocando `--pass 'SENHA'` por `--hash <PassNTLMv2Hex>` (pegue o
      valor de `PassNTLMv2` de um `cntlm.ini` real) — deve chegar ao mesmo
      resultado final, sem a senha em texto claro em nenhum momento.
- [ ] Anote a linha **"Auth mode"** implícita nas flags do CHALLENGE (ver
      `NTLMSSP_NEGOTIATE_TARGET_INFO`/`NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY`
      impressas) — é o que o `HashValidator` (seção 3) resume automaticamente.

Erros esperados e o que significam:

| Sintoma | Causa provável |
| --- | --- |
| `Falha no handshake NTLM: Connection refused` / timeout | host:porta errado, proxy inacessível da rede atual, firewall |
| Primeira resposta não é `407` | proxy não exige NTLM nesse destino/rota, ou não suporta NTLM |
| `407 recebido, mas sem CHALLENGE NTLM em Proxy-Authenticate` | proxy exige outro esquema (Basic/Negotiate/Kerberos), não NTLM |
| `NtlmMessageException` ao decodificar o CHALLENGE | proxy mandou algo fora do formato MS-NLMP esperado — reportar como bug |

## 2. `HashValidator` — "meu cntlm.ini está correto?"

Use um `cntlm.ini` real (ou uma cópia com a senha/host que você tem em mãos).

```bash
java -jar target/FamNTLM2-1.0-SNAPSHOT-hash-validator.jar \
  --config /caminho/para/cntlm.ini \
  --user 'DOMAIN\usuario' \
  --pass 'SENHA' \
  --proxy PROXY_HOST:PROXY_PORTA
```

Roteiro:

- [ ] Seção "Comparação de hash": confira se `Hash no .ini` e `Hash
      calculado` batem (`Batem? SIM`). Se o `.ini` só tiver `PassNT`/`PassLM`
      (sem `PassNTLMv2`), o relatório usa esse hash legado para a comparação
      — leia o rótulo "Tipo de hash no .ini" para saber qual foi usado.
- [ ] Seção "Teste contra o proxy": deve reaproveitar o mesmo handshake do
      `NtlmDebugger` (o relatório completo do passo 1 aparece embutido aqui)
      e terminar em `Teste contra proxy: SUCESSO (HTTP 2xx)` — se dizer
      `FALHA`, o hash do `.ini` (ou a senha, se só houver hash legado) não
      autentica de verdade nesse proxy, mesmo que a comparação de hash acima
      tenha batido.
- [ ] Confira `Auth mode detectado pelo servidor` — indica se o proxy sinaliza
      TargetInfo (NTLMv2) ou Extended Session Security (NTLM2SR, **não
      implementado** neste projeto — ver limitações).
- [ ] `echo $?` (Linux/macOS) ou `echo $LASTEXITCODE` (PowerShell) logo depois:
      `0` = `.ini` correto (hash bate **e** autenticou); `1` = algum dos dois
      falhou (ver texto de "Diagnóstico" impresso).
- [ ] Repita com um hash **propositalmente errado** no `.ini` (edite uma
      cópia, mude um caractere do `PassNTLMv2`) e confirme que o relatório
      mostra `Batem? NÃO` e o exit code vira `1` — valida que a ferramenta
      realmente pega divergência, não só ecoa "sucesso" sempre.

## 3. `ProxyServer` — uso fim a fim

```bash
java -jar target/FamNTLM2-1.0-SNAPSHOT.jar \
  --port 3128 \
  --config /caminho/para/cntlm.ini \
  --user 'DOMAIN\usuario' \
  --pass 'SENHA'
```

Roteiro:

- [ ] Log de startup mostra o(s) proxy(s) upstream do `.ini`, `NoProxy` e modo
      de auth.
- [ ] Configure o proxy HTTP do navegador (ou `curl -x http://localhost:3128
      http://example.com`) para `localhost:3128` e navegue — deve funcionar
      para sites HTTP e HTTPS (túnel `CONNECT`).
- [ ] `curl -x http://localhost:3128 http://localhost:3128/cntlm-status` deve
      responder o JSON de status (`uptimeSeconds`, `activeConnections`,
      `upstreamProxy`, `authMode`).
- [ ] **Limitação conhecida (ver README):** a autenticação NTLM real ainda
      não está implementada *dentro do fluxo do proxy* — ele usa
      `Proxy-Authorization: Basic` como placeholder. Se o proxy corporativo
      exigir NTLM de verdade, o `ProxyServer` vai repassar o `407` do
      upstream ao cliente sem resolvê-lo. Isso é esperado nesta fase; é
      exatamente por isso que os passos 1 e 2 (que já usam `NtlmEngine`/NTLM
      real) existem como ferramentas avulsas de diagnóstico.
- [ ] `Ctrl+C` deve encerrar graciosamente (log de shutdown, sem travar o
      terminal).

## Registro do resultado

Para cada rodada, vale anotar: data, proxy testado (host:porta), usuário
(sem a senha!), resultado de cada ferramenta (SUCESSO/FALHA + status HTTP) e
qualquer mensagem de erro relevante. Isso facilita comparar entre execuções
se o comportamento do proxy corporativo mudar.
