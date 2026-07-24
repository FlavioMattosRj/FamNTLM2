# FamNTLM2

Proxy HTTP/HTTPS forward, em Java 21, com relay via *virtual threads*. Aceita
requisições `CONNECT` (túnel TCP, tipicamente HTTPS) e requisições HTTP comuns
(`GET`, `POST`, etc.), repassando-as diretamente ao destino ou através de um ou
mais proxies upstream configurados num arquivo `cntlm.ini` (com failover entre
eles), respeitando uma lista `NoProxy` de padrões glob/wildcard.

> Autenticação NTLM real ainda **não** está implementada — o que existe hoje é
> um placeholder via `Proxy-Authorization: Basic`. Ver [Limitações
> conhecidas](#limitações-conhecidas).

## Requisitos

- JDK 21+
- Maven 3.9+

## Build

Gera um jar executável com todas as dependências embutidas (fat jar, via
`maven-shade-plugin`):

```bash
mvn package
```

O artefato fica em `target/FamNTLM2-1.0-SNAPSHOT.jar`.

## Uso

```bash
java -jar target/FamNTLM2-1.0-SNAPSHOT.jar \
  --port 3128 \
  --config /etc/cntlm.ini \
  --user DOMAIN\User \
  --pass senha
```

| Argumento | Obrigatório | Descrição |
| --- | --- | --- |
| `--port <porta>` | não | Porta em que o proxy escuta (padrão `3128`). |
| `--config <caminho>` | não | Caminho para um `cntlm.ini`. Sem ele, o proxy roda em **modo direto** (sem proxy upstream, sem autenticação). |
| `--user <[DOMAIN\]usuário>` | não | Usuário (e domínio opcional) para autenticar no(s) proxy(s) upstream. |
| `--pass <senha>` | não | Senha em texto claro. **Evite em produção** — fica visível a outros processos do mesmo usuário via `ps`/Gerenciador de Tarefas na maioria dos SOs. |

Credenciais são resolvidas nesta ordem de prioridade: `--user`/`--pass` →
variáveis de ambiente `CNTLM_USER`/`CNTLM_PASS` → `Username`/`Domain` do
`cntlm.ini` → prompt interativo (`Console.readPassword`, exige terminal
interativo). Se o `cntlm.ini` já tiver um hash pré-calculado (`PassNTLMv2`,
`PassNT` ou `PassLM`) e nenhuma senha em texto claro for fornecida, o proxy
opera sem nunca ter a senha em claro em memória — mas, por ora, isso também
significa que nenhum `Proxy-Authorization` é enviado (ver limitações).

Encerramento gracioso com `Ctrl+C` (shutdown hook fecha o `ServerSocket` e
drena as conexões em andamento).

### O arquivo `cntlm.ini`

Formato compatível com o cntlm clássico — uma diretiva por linha (`Chave
valor`), comentários com `#`, linhas em branco ignoradas, diretivas repetíveis
(`Proxy`, `Listen`, `NoProxy`, `Tunnel`):

```ini
Username        jdoe
Domain          CORP
Workstation     MEUPC

Proxy           proxy1.corp.example.com:8080
Proxy           proxy2.corp.example.com:3128    # usado se o primeiro falhar

Listen          3128

NoProxy         localhost, 127.0.0.*, *.local

Auth            NTLMv2

PassNTLMv2      8846F7EAEE8FB117AD06BDD830B7586C
PassNT          E19CCF75EE54E106
PassLM          2A9C4AA96C8CD1EF

Flags           0x06820000

SOCKS5Proxy     8010
SOCKS5User      socksuser
SOCKS5Password  sockspass
SOCKS5Port      8010

Tunnel          20022:localhost:22
```

Campos suportados pelo parser (`IniParser`/`CntlmConfig`): `Username`,
`Domain`, `Workstation`, `Proxy` (múltiplos, com failover), `Listen`
(múltiplos — hoje só informativo, ver limitações), `NoProxy` (padrões
glob/wildcard), `Auth` (`NTLMv2`/`NTLM`/`LM`/`NTLM2SR`), `PassNTLMv2`/`PassNT`/
`PassLM` (hashes hex), `Flags` (hex), `SOCKS5Proxy`/`SOCKS5User`/
`SOCKS5Password`/`SOCKS5Port` (parseados, ainda não usados — ver limitações),
`Tunnel` (`localport:remotehost:remoteport`, parseado, ainda não usado).

### Testando com um navegador

Configure o proxy HTTP **e** HTTPS do navegador para `localhost:3128` (sem
autenticação do lado do navegador) e navegue normalmente. Sites HTTP são
encaminhados e reescritos pelo proxy; sites HTTPS abrem um túnel `CONNECT`
opaco (o proxy não decodifica o tráfego, apenas repassa os bytes). Se
`--config` apontar para um `cntlm.ini` com `Proxy`, as requisições são
roteadas por ele (com `Proxy-Authorization: Basic` como placeholder de
autenticação); hosts que baterem em `NoProxy` sempre vão direto.

### Endpoint de status: `GET /cntlm-status`

Endpoint interno de debug, respondido diretamente pelo próprio proxy (sem
encaminhar a lugar nenhum) quando o destino é `localhost`/`127.0.0.1`/`::1`:

```bash
curl -x http://localhost:3128 http://localhost:3128/cntlm-status
```

```json
{
  "uptimeSeconds": 42,
  "activeConnections": 1,
  "upstreamProxy": "proxy1.corp.example.com:8080",
  "authMode": "texto-claro (Proxy-Authorization Basic placeholder; NTLM real ainda não implementado)"
}
```

## Executando os testes

```bash
mvn test
```

## Arquitetura

```text
ProxyServer                 -- ServerSocket + Executors.newVirtualThreadPerTaskExecutor()
  │                             loga porta/proxies/auth/NoProxy no startup
  └─ ConnectionHandler       -- parseia a requisição e despacha
       │                        (mantém ProxyStatus: conexões ativas/uptime)
       ├─ StatusEndpoint     -- GET /cntlm-status em host loopback: responde direto
       ├─ HttpRequestParser  -- parsing manual de método/URL/versão/headers
       ├─ ConnectHandler     -- CONNECT: túnel TCP bidirecional (direto ou via proxy)
       └─ HttpForwardHandler -- GET/POST/...: encaminha e faz streaming da resposta

UpstreamConnector   -- decide direto vs. proxy(s) do cntlm.ini (failover),
                        aplica NoProxy, monta Proxy-Authorization e negocia
                        CONNECT com o proxy upstream quando necessário
CntlmConfig         -- config imutável (record) parseada do cntlm.ini
IniParser           -- parsing genérico "Chave valor" do formato .ini do cntlm
CredentialStore     -- resolve usuário/senha (CLI > env > .ini > prompt),
                        senha só como char[], nunca logada em claro
ProxyHealthChecker  -- testa conectividade dos proxies do .ini no startup
ProxyRuntimeContext -- agrupa UpstreamConnector + ProxyStatus + config/credenciais
```

- **ProxyServer**: abre o `ServerSocket` na porta configurada, loga um resumo
  do startup (porta, proxies upstream, modo de auth, `NoProxy`) e aceita
  conexões em virtual threads.
- **ConnectionHandler**: ponto de entrada de cada conexão; faz o parsing da
  primeira requisição, intercepta `/cntlm-status`, e despacha para o handler
  certo — sem deixar exceções derrubarem o servidor.
- **HttpRequestParser**: lê a requisição byte a byte (sem bibliotecas HTTP
  externas), extraindo método, URL/host/porta de destino, versão HTTP e
  headers.
- **ConnectHandler**: abre o túnel com o destino via `UpstreamConnector`,
  responde `200 Connection established` (ou repassa a recusa do proxy
  upstream, ex. 407) e faz o relay bidirecional em duas virtual threads,
  fechando ambos os lados quando qualquer um encerra.
- **HttpForwardHandler**: resolve o destino via `UpstreamConnector`, reescreve
  a request line quando necessário, remove headers hop-by-hop, adiciona
  `Proxy-Authorization` quando roteado por proxy, repassa o corpo e faz
  streaming da resposta de volta ao cliente, reutilizando a conexão upstream
  entre requisições (keep-alive) quando possível.
- **UpstreamConnector**: único ponto que decide "direto ou por qual proxy" —
  aplica `NoProxy`, tenta os proxies do `.ini` em ordem (failover), monta o
  header `Proxy-Authorization: Basic` (placeholder) e faz o handshake
  `CONNECT` com o proxy upstream para túneis.
- **CntlmConfig**/**IniParser**: parsing imutável do `cntlm.ini`.
- **CredentialStore**: resolve credenciais com a senha sempre em `char[]`
  (nunca `String`, nunca logada em claro); permite operar só com hash
  (`PassNTLMv2`/`PassNT`/`PassLM`) sem senha em texto claro.
- **ProxyHealthChecker**: testa TCP connect em cada proxy do `.ini` no
  startup e loga o resultado.
- **ProxyStatus**/**ProxyRuntimeContext**/**StatusEndpoint**: estado
  compartilhado (uptime, conexões ativas) e o endpoint `/cntlm-status`.

## Limitações conhecidas

1. **Sem NTLM real**: a autenticação com o proxy upstream usa
   `Proxy-Authorization: Basic` como placeholder (texto claro em Base64); se o
   proxy exigir NTLM de verdade, ou só houver hash (`PassNTLMv2`/...) sem
   senha em claro, nenhum header de auth é enviado e um eventual `407` é
   apenas repassado ao cliente como qualquer outra resposta.
2. **`Listen` do `.ini` não é usado para bind múltiplo**: o proxy escuta numa
   única porta (`--port`); entradas `Listen` no `cntlm.ini` são só logadas,
   não aplicadas.
3. **SOCKS5 e `Tunnel` são parseados mas não implementados**: `CntlmConfig`
   entende essas diretivas, mas nada no proxy ainda abre um listener SOCKS5
   ou um túnel de porta local independente do fluxo HTTP/CONNECT.
4. **Sem pool de conexões compartilhado**: o reuso de conexão upstream
   (keep-alive) vale por conexão de cliente; não há pool compartilhado entre
   clientes diferentes do proxy.
5. **Corpo de requisição chunked é bufferizado por completo** em memória antes
   de repassar ao destino (não é streaming real nesse caso específico), já que
   o header `Transfer-Encoding` é removido do que é repassado.
6. **Sem timeouts de leitura em requisições já em andamento** — só há timeout
   de conexão; um cliente ou servidor lento pode manter uma virtual thread
   bloqueada indefinidamente em I/O.
7. **Sem tratamento especial para `Upgrade`** (ex.: WebSocket) fora do túnel
   `CONNECT`.
8. **`--pass` na linha de comando é visível a outros processos** do mesmo
   usuário na maioria dos SOs; prefira `CNTLM_PASS` ou o prompt interativo.
9. **Sem métricas/observabilidade estruturada** além dos logs via SLF4J e do
   `/cntlm-status` (uptime, conexões ativas, proxy atual, modo de auth).
