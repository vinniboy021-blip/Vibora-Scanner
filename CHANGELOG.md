# Changelog

Todas as mudanças notáveis do projeto, por versão. Datas no formato AAAA-MM-DD.

## [0.11.0]

### Adicionado
- `--zap`: dispara uma varredura ativa do OWASP ZAP contra cada porta HTTP/HTTPS
  encontrada (requer `ZAP_URL`, `ZAP_API_KEY`). Cumpre o mesmo papel do `--burp`, mas contra
  um scanner open-source de verdade — **validado ao vivo** contra um ZAP real (imagem
  `zaproxy/zap-stable`, agora também em `lab/docker-compose.yml`), chamada real de
  `accessUrl`/`ascan`/`status`/`alerts` e formato de resposta conferido contra a API real
  (2.17.1), não só pela documentação.

### Corrigido
- **Bug real, achado testando `--zap` ao vivo**: a checagem interna de "esta porta fala
  HTTP(S)?" olhava `r.service` (o nome do serviço já identificado), que vira algo como
  "nginx 1.19.10" ou "Apache httpd 2.4.25" quando o produto é reconhecido — nunca começa
  com "HTTP"/"HTTPS", mesmo sendo claramente um servidor HTTP. Isso fazia `--burp`/`--zap`
  nunca disparar contra nenhum servidor web cujo produto o Víbora já tivesse identificado
  (ou seja, a maioria dos casos reais) — só contra portas HTTP sem produto reconhecido.
  Corrigido para olhar o banner (`HTTP/` no início) e `tls.is_some()`, não o nome do
  serviço; afeta `--burp` e `--zap` igualmente, embora só o segundo tenha podido ser
  reconfirmado ao vivo depois do conserto.
- **Vazamento de segredo, achado em revisão de código**: `--burp` montava a URL de
  acompanhamento da varredura (impressa no relatório, inclusive em arquivo salvo com
  `-o`) a partir do cabeçalho `Location` que o Burp devolve — e esse `Location` carrega a
  própria chave de API no caminho (`/{api_key}/v0.1/scan/...`), já que é assim que a API do
  Burp autentica a requisição. Guardar/imprimir essa URL vazava `BURP_API_KEY` para
  qualquer relatório salvo ou compartilhado, exatamente o que a convenção deste projeto de
  só aceitar chaves por variável de ambiente existe para evitar. Corrigido: `start_scan`
  agora extrai e devolve só o identificador da tarefa (o segmento final do caminho, que
  nunca contém a chave), e `scan_status` remonta a URL completa internamente a partir dele.
- **Ruído de erro, achado na mesma revisão**: quando `--burp`/`--zap`/`--metasploit` tinham
  configuração ausente (`BURP_URL`, `ZAP_URL`, `METASPLOIT_URL`, etc. não definidas), o erro
  era marcado em **toda** porta aberta do relatório, inclusive portas SSH/FTP/MySQL que essas
  integrações nunca tentariam tocar. Corrigido para marcar o erro só nas portas que a busca
  de fato teria mirado (HTTP/HTTPS para Burp/ZAP; produto identificado para Metasploit).

## [0.10.0]

### Adicionado
- `lab/`: laboratório Docker Compose com serviços de propósito inseguros (vsftpd, OpenSSH,
  MySQL 5.7, Redis sem autenticação, nginx antigo, nginx com TLS autoassinado e já
  expirado, DVWA, Samba e um `msfrpcd` real) para testar o Víbora contra alvos de verdade,
  sem precisar de nenhum host externo.

### Corrigido
- `--metasploit`: validado ao vivo pela primeira vez contra um `msfrpcd` real (rodando no
  laboratório acima), o que revelou um bug genuíno não visto pelos testes unitários/de
  documentação: o `msfrpcd` codifica texto (chaves e valores de mapas) como MessagePack
  "bin" (formato cru legado), não como "str" — o cliente só reconhecia o segundo e por isso
  todo login/busca falhava com "resposta sem token". Corrigido, com teste de regressão.
  `--metasploit` deixa de ser só "validado por documentação" e passa a ter uma validação
  ao vivo real (contra essa imagem específica); `--burp` continua só por documentação, por
  não haver imagem redistribuível do Burp Suite para compor um laboratório público.

## [0.9.0]

### Adicionado (experimental, sem validação ao vivo)
- `--metasploit`: busca módulos do Metasploit (`module.search` via RPC MessagePack do
  `msfrpcd`) para cada serviço identificado. Configuração só por ambiente: `METASPLOIT_URL`,
  `METASPLOIT_USER`, `METASPLOIT_PASS`, e opcionalmente `METASPLOIT_INSECURE_TLS=1` (o
  `msfrpcd` usa certificado autoassinado por padrão).
- `--burp`: dispara uma varredura ativa do Burp Suite (API REST) contra cada porta
  HTTP/HTTPS encontrada e devolve a URL para acompanhar — não espera o resultado, porque uma
  varredura ativa de verdade leva minutos a horas. Configuração: `BURP_URL`, `BURP_API_KEY`.
- **Aviso de confiança**: nenhuma das duas integrações pôde ser testada contra uma instância
  real de `msfrpcd`/Burp neste ambiente de desenvolvimento (nenhuma estava disponível, e os
  hosts de rede necessários não são universais como os do NVD/Shodan/VirusTotal). Foram
  testadas: (a) com testes unitários de round-trip da própria codificação/decodificação
  MessagePack e JSON que o cliente usa; e (b) ao vivo, contra um servidor local escrito só
  para este teste que imita o formato de resposta documentado de cada API — não contra o
  software real. Uma configuração ausente/incorreta nunca derruba a varredura inteira: só
  marca o erro na porta afetada (bug corrigido ainda nesta mesma versão, antes do commit).
  Veja os avisos completos no topo de `src/msf.rs` e `src/burp.rs`.

## [0.8.0]

### Adicionado
- `--shodan` e `--virustotal`: enriquecem o relatório com o que já se sabia publicamente
  sobre cada host encontrado (Shodan: portas/CVEs já indexadas, organização, SO; VirusTotal:
  reputação do IP). Chaves só pelo ambiente (`SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY`), nunca
  por flag, como o `NVD_API_KEY` já existente.

### Não incluído (do pedido original de integrar sete "servidores MCP")
- **CVE**: já coberto pela consulta real ao NVD (`--online`, `vulndb.rs`); nada a acrescentar.
- **Semgrep**: é análise estática de código-fonte — não há alvo de rede a que se aplique
  num scanner como este.
- **Burp (REST API)** e **Metasploit (RPC)**: pedem uma instância própria rodando e
  acessível (Burp com a API ligada, `msfrpcd`); nenhuma estava disponível para implementar
  e validar de verdade neste ambiente.
- **Kali**: não é uma API, é um conjunto de ferramentas de linha de comando (nmap, nikto,
  ...) — chamá-las duplicaria o que o próprio Víbora já faz.
- Os motivos completos, e os testes feitos para Shodan/VirusTotal (contra um servidor local
  simulando as respostas reais, já que os hosts de ambos não estão liberados na rede deste
  ambiente de desenvolvimento), estão comentados no topo de `src/intel.rs`.

## [0.7.0]

### Adicionado
- `--config arquivo.toml`: roda uma varredura a partir de um arquivo TOML em vez de flags
  (mesmas opções, em `snake_case`); o alvo posicional, se dado, sobrepõe o do arquivo.
- `--completions <shell>`: imprime um script de autocompleção (bash/zsh/fish/powershell/elvish).
- GUI: a tabela de resultados agora mostra também os detalhes de TLS (protocolo, CN,
  expirado/autoassinado) e as CVEs reais do NVD quando `--online` está ligado; botões para
  baixar o relatório em HTML, JSON ou Markdown direto da página.
- Integração contínua (GitHub Actions): `cargo fmt --check`, `cargo clippy -D warnings`
  (com e sem a feature `gui`), `cargo build`/`cargo test` e `cargo audit` a cada push/PR.

### Mudado
- A GUI (axum e dependências) agora é uma *feature* opcional (`gui`, ligada por padrão).
  `cargo build --no-default-features` gera um binário só de CLI, menor e mais rápido de
  compilar.
- Todo o código-fonte passou por `cargo fmt` (estilo padrão do rustfmt), sem mudança de
  comportamento.

## [0.6.0]

### Adicionado
- Interface web local (`--gui`, `--gui-bind`): formulário no navegador para configurar e
  rodar a mesma varredura da CLI, com uma API própria (`POST /api/scan`).
- `src/pipeline.rs`: motor de varredura extraído de `main.rs` e compartilhado entre a CLI
  e a GUI.

## [0.5.0]

### Adicionado
- Descoberta de hosts por ARP (`--discover-method arp`), via raw socket AF_PACKET
  (Linux, requer root/`CAP_NET_RAW`).
- Probes de aplicação para RDP (negociação X.224, detecta modo de segurança fraco),
  MSSQL (TDS PRELOGIN, detecta login sem TLS) e MongoDB (OP_QUERY/BSON mínimo, detecta
  acesso sem autenticação).

### Corrigido
- Descoberta por ARP escolhia a interface de rede errada quando o alvo-amostra coincidia
  com o próprio IP do scanner.
- Sondas ARP concorrentes podiam "roubar" via `recv()` a resposta destinada a outra sonda,
  por compartilharem o mesmo socket sem coordenação — corrigido com uma thread leitora
  dedicada e canais `oneshot` por IP.

## [0.4.0]

### Adicionado
- SYN scan (`--syn`): varredura de meia-abertura via raw socket (`IP_HDRINCL`).
- `--exclude-hosts` / `--exclude-ports`.
- `--rules-file`: regras de CVE extras via arquivo JSON.
- `--verbose`: mostra em stderr os bytes crus enviados/recebidos de cada probe.
- Cache em disco (24h) para consultas ao NVD.
- Jitter na limitação de taxa (`--max-rate`), para não gerar um padrão de tráfego regular.

## [0.3.0]

### Adicionado
- Suporte a CIDR e múltiplos alvos (lista, `@arquivo`), com `--max-hosts` como proteção.
- Varredura UDP com probes para DNS, NTP e SNMP.
- Inspeção de TLS real (handshake, CN, emissor, SANs, validade, autoassinado/expirado).
- Impressão digital de SO por TTL do ICMP.
- Consulta online ao NVD real (`--online`), com CPE por produto identificado.
- Relatório em texto, JSON, Markdown e HTML.
- Limitação de taxa (`--max-rate`) e novas tentativas (`--retries`).
- Testes unitários cobrindo os módulos principais.

### Corrigido
- Correspondência de CVE por versão deixou de usar regex ingênua por CVE (que gerava
  falsos positivos/negativos, ex. nginx 1.17 sendo incorretamente marcado por um bug já
  corrigido na 1.13.3) e passou a comparar versões de verdade.
- Impressão digital de SO lia a TTL da própria máquina que varria, não a do alvo.
- Identificação de serviço MySQL/MariaDB passou a usar o handshake binário real, em vez de
  só regex sobre o banner de texto.
- Consulta online ao NVD que falhava silenciosamente aparecia como "0 vulnerabilidades
  confirmadas"; passou a expor o erro explicitamente no relatório.

## [0.2.0]

### Adicionado
- Identificação de produto e versão de serviço via banner/handshake (HTTP, SSH, FTP, SMTP,
  MySQL/MariaDB, Redis, SMBv1, SNMP), além da porta.
- Base embutida de regras de CVE por produto/versão.

## [0.1.0]

### Adicionado
- Primeira versão: descoberta de host via ping, varredura de portas TCP por connect scan,
  relatório em texto.
