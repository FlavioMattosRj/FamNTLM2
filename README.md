# FamNTLM2

Proxy HTTP/HTTPS forward, em Java 21, com relay via *virtual threads*. Aceita
requisições `CONNECT` (túnel TCP, tipicamente HTTPS) e requisições HTTP comuns
(`GET`, `POST`, etc.), repassando-as diretamente ao destino ou através do proxy
configurado no sistema (`java.net.ProxySelector`).

> Autenticação NTLM ainda **não** está implementada — ver [Limitações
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
java -jar target/FamNTLM2-1.0-SNAPSHOT.jar --port 3128
```

- `--port <porta>`: porta em que o proxy escuta (padrão `3128` se omitida).
- Encerramento gracioso com `Ctrl+C` (shutdown hook fecha o `ServerSocket` e
  drena as conexões em andamento).

### Testando com um navegador

Configure o proxy HTTP **e** HTTPS do navegador para `localhost:3128` (sem
autenticação) e navegue normalmente. Sites HTTP são encaminhados e reescritos
pelo proxy; sites HTTPS abrem um túnel `CONNECT` opaco (o proxy não decodifica
o tráfego, apenas repassa os bytes).

## Executando os testes

```bash
mvn test
```

## Arquitetura

```
ProxyServer            -- ServerSocket + Executors.newVirtualThreadPerTaskExecutor()
  └─ ConnectionHandler  -- parseia a requisição e despacha
       ├─ HttpRequestParser -- parsing manual de método/URL/versão/headers
       ├─ ConnectHandler        -- CONNECT: túnel TCP bidirecional
       └─ HttpForwardHandler    -- GET/POST/...: encaminha e faz streaming da resposta
```

- **ProxyServer**: abre o `ServerSocket` na porta configurada e aceita
  conexões em virtual threads.
- **ConnectionHandler**: ponto de entrada de cada conexão; faz o parsing da
  primeira requisição e despacha para o handler certo, sem deixar exceções
  derrubarem o servidor.
- **HttpRequestParser**: lê a requisição byte a byte (sem bibliotecas HTTP
  externas), extraindo método, URL/host/porta de destino, versão HTTP e
  headers.
- **ConnectHandler**: abre o túnel com o destino, responde
  `200 Connection established` e faz o relay bidirecional em duas virtual
  threads, fechando ambos os lados quando qualquer um encerra.
- **HttpForwardHandler**: resolve o destino (direto ou via proxy do sistema),
  reescreve a request line quando necessário, remove headers hop-by-hop,
  repassa o corpo e faz streaming da resposta de volta ao cliente, reutilizando
  a conexão upstream entre requisições (keep-alive) quando possível.

## Limitações conhecidas

1. **Sem NTLM**: se o proxy upstream exigir autenticação, o `407` é apenas
   repassado ao cliente como qualquer outra resposta.
2. **`CONNECT` sempre direto**: `ConnectHandler` não consulta o
   `ProxySelector` — o túnel HTTPS é sempre aberto diretamente com o destino,
   ignorando qualquer proxy do sistema configurado.
3. **Sem pool de conexões compartilhado**: o reuso de conexão upstream
   (keep-alive) vale por conexão de cliente; não há pool compartilhado entre
   clientes diferentes do proxy.
4. **Corpo de requisição chunked é bufferizado por completo** em memória antes
   de repassar ao destino (não é streaming real nesse caso específico), já que
   o header `Transfer-Encoding` é removido do que é repassado.
5. **Sem timeouts de leitura em requisições já em andamento** — só há timeout
   de conexão; um cliente ou servidor lento pode manter uma virtual thread
   bloqueada indefinidamente em I/O.
6. **Sem tratamento especial para `Upgrade`** (ex.: WebSocket) fora do túnel
   `CONNECT`.
7. **Sem métricas/observabilidade estruturada** além dos logs via SLF4J.
