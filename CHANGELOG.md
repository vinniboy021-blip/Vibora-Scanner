# Changelog

Todas as mudanças notáveis do projeto, por versão. Datas no formato AAAA-MM-DD.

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
