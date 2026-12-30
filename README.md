# 🐍 Víbora Scanner

[![Licença: MIT](https://img.shields.io/badge/licença-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-edition%202021-orange.svg)](Cargo.toml)
[![Versão](https://img.shields.io/badge/versão-0.11.0-informational.svg)](CHANGELOG.md)

**Víbora Scanner** é um scanner de rede para pentest e segurança ofensiva, escrito em Rust: descoberta de hosts,
varredura de portas TCP/UDP, identificação de serviços e versões, inspeção de TLS,
correlação com CVEs conhecidas e uma interface web local opcional.

> [!WARNING]
> **Use somente contra alvos que você tem autorização explícita para testar.** Varrer redes
> ou hosts sem autorização pode violar leis locais (no Brasil, entre outras normas, a Lei
> 12.737/2012 e o Marco Civil da Internet). Esta ferramenta é fornecida para uso em
> engajamentos de pentest autorizados, laboratórios próprios e competições de CTF.

## Sumário

- [Recursos](#recursos)
- [Build](#build)
- [Uso pela linha de comando](#uso-pela-linha-de-comando)
- [Interface web (GUI)](#interface-web-gui)
- [Arquitetura](#arquitetura)
- [Limitações conhecidas](#limitações-conhecidas)
- [Testes](#testes)
- [Changelog](#changelog)
- [Licença](#licença)

## Recursos

- **Descoberta de hosts**: por ICMP (`--discover-method ping`, atravessa roteadores) ou por
  ARP (`--discover-method arp`, só na mesma rede local, mas não depende de ICMP liberado;
  requer Linux + root/`CAP_NET_RAW`).
- **Varredura de portas**: *connect scan* TCP convencional (com banner e versão de serviço),
  *SYN scan* opcional (meia-abertura, mais rápido e discreto, requer root), e varredura UDP
  com probes específicos para DNS, NTP e SNMP.
- **Alvos**: IP único, hostname, CIDR (`192.168.0.0/24`), lista separada por vírgula ou
  `@arquivo` (um alvo por linha), com `--exclude-hosts`/`--exclude-ports` para recortar.
- **Identificação de serviço e versão** via banner/handshake real, não só pela porta:
  HTTP, SSH, FTP, SMTP, MySQL/MariaDB, PostgreSQL, Redis, SMBv1, SNMP, NTP, DNS, **RDP**,
  **MSSQL** e **MongoDB**.
- **TLS**: handshake real (TLS 1.2/1.3), extrai CN, emissor, SANs, validade e sinaliza
  certificado expirado ou autoassinado.
- **Impressão digital de SO** por TTL do ICMP (heurística: 64 Linux/BSD/macOS, 128 Windows,
  255 Unix antigo/equipamento de rede).
- **CVEs por versão**: base embutida de regras conhecidas + consulta opcional e com cache
  de 24h ao NVD real (`--online`), e suporte a regras externas em JSON (`--rules-file`).
- **Relatório** em texto, JSON, Markdown ou HTML (`-f`/`--format`).
- **Limitação de taxa** (`--max-rate`) com jitter para não gerar um padrão de tráfego
  perfeitamente regular, e `--verbose` para depurar bytes crus enviados/recebidos.
- **Interface web local** (`--gui`): formulário no navegador para configurar e rodar a
  mesma varredura, sem precisar decorar flags.

## Build

Requer Rust (edição 2021) e, para `--syn`/`--discover-method arp`, Linux com privilégio de
root ou `CAP_NET_RAW`.

```bash
cargo build --release
./target/release/vibora --help
```

A GUI web (`--gui`) puxa dependências extra (axum e companhia). Para um binário só de CLI,
menor e mais rápido de compilar:

```bash
cargo build --release --no-default-features
```

### Completions de shell

```bash
vibora --completions bash > /etc/bash_completion.d/vibora   # ou zsh/fish/powershell/elvish
```

## Uso pela linha de comando

```bash
# Varredura simples nas portas mais comuns
vibora 192.168.0.10

# Descoberta de hosts ativos antes de varrer, numa /24
vibora 192.168.0.0/24 --discover -p 22,80,443

# Lista de alvos a partir de um arquivo, portas UDP, relatório em HTML salvo em arquivo
vibora @alvos.txt --udp-ports 53,123,161 -f html -o relatorio.html

# Intervalo de portas, taxa limitada e consulta de CVEs reais ao NVD
vibora exemplo.lab -p 1-1024 --max-rate 50 --online

# SYN scan (meia-abertura), mais rápido e discreto — requer root
sudo vibora 10.0.0.0/24 --syn -p 1-1000

# Descoberta por ARP em vez de ping, só funciona na mesma rede local
sudo vibora 10.0.0.0/24 --discover --discover-method arp

# Mesma varredura, a partir de um arquivo de configuração em vez de flags
vibora --config scan.toml
```

Exemplo de `scan.toml` (mesmos campos de `pipeline::ScanOptions`, em `snake_case`; os ausentes
caem no padrão da CLI):

```toml
target = "192.168.0.0/24"
ports = "22,80,443"
discover = true
discover_method = "arp"
online = true
```

### Principais flags

| Flag | Descrição |
| --- | --- |
| `-p, --ports` | Portas TCP, ex. `22,80,8000-8100` (padrão: lista de portas comuns) |
| `--udp-ports` | Portas UDP a varrer |
| `--exclude-hosts` / `--exclude-ports` | Recorta alvos/portas, mesma sintaxe do alvo principal |
| `--discover` / `--discover-method` | Descoberta de hosts ativos antes da varredura (`ping` ou `arp`) |
| `--syn` | SYN scan (meia-abertura); sem banner/TLS/versão de serviço |
| `-c, --concurrency` | Tentativas simultâneas (padrão 200) |
| `--max-rate` | Tentativas por segundo no total, com jitter (0 = sem limite) |
| `--connect-timeout` / `--read-timeout` / `--retries` | Controle de tempo e novas tentativas |
| `--no-tls` / `--no-os` | Desliga inspeção de TLS / palpite de SO |
| `--online` / `--nvd-url` | Consulta CVEs reais no NVD (cache de 24h); aceita `NVD_API_KEY` |
| `--rules-file` | Regras de CVE extras, em JSON (veja `fingerprints::CustomRule`) |
| `--shodan` | Consulta o Shodan sobre cada host encontrado; precisa de `SHODAN_API_KEY` |
| `--virustotal` | Consulta a reputação de cada host no VirusTotal; precisa de `VIRUSTOTAL_API_KEY` |
| `--metasploit` | **Experimental.** Busca módulos no Metasploit (`msfrpcd`); precisa de `METASPLOIT_URL`/`_USER`/`_PASS` |
| `--burp` | **Experimental, sem validação ao vivo.** Dispara varredura ativa do Burp em cada porta HTTP(S); precisa de `BURP_URL`/`BURP_API_KEY` |
| `--zap` | Dispara varredura ativa do OWASP ZAP em cada porta HTTP(S); precisa de `ZAP_URL`/`ZAP_API_KEY` |
| `-f, --format` | `text`, `json`, `markdown` ou `html` |
| `-o, --output` | Salva o relatório em arquivo em vez de imprimir |
| `-v, --verbose` | Mostra em stderr os bytes crus de cada probe |
| `--gui` / `--gui-bind` | Sobe a interface web local em vez de rodar pela CLI |
| `--config` | Lê as opções de um arquivo TOML em vez da linha de comando |
| `--completions` | Imprime o script de autocompleção do shell indicado e sai |

Rode `vibora --help` para a lista completa e os valores padrão.

## Interface web (GUI)

```bash
vibora --gui
# abra http://127.0.0.1:8787 no navegador
```

Por padrão a GUI escuta somente em loopback (`127.0.0.1:8787`), porque ela roda varreduras
reais — como root, se o binário rodar como root — a partir desta máquina: expor essa porta
numa rede dá a qualquer um que a alcance esse mesmo poder. Para mudar o endereço, use
`--gui-bind host:porta` (a ferramenta avisa explicitamente se o endereço não for loopback).

| Formulário | Resultado de uma varredura |
| --- | --- |
| ![Formulário da GUI](docs/gui-form.png) | ![Resultado da varredura](docs/gui-results.png) |

A GUI expõe uma única rota de API, `POST /api/scan`, que aceita um corpo JSON com os mesmos
parâmetros da CLI (veja `src/gui.rs`) e devolve o relatório em JSON.

## Arquitetura

```
src/
├── main.rs         CLI (clap): parsing de argumentos e renderização do relatório
├── pipeline.rs     motor de varredura compartilhado entre CLI e GUI
├── gui.rs + gui/   servidor web (axum) e página única (HTML/CSS/JS embutidos)
├── scanner.rs      orquestração: connect scan, UDP, descoberta, concorrência/taxa
├── synscan.rs      SYN scan via socket raw (IP_HDRINCL)
├── arp.rs          descoberta por ARP via AF_PACKET (Linux)
├── icmp.rs         ping raw + heurística de SO pelo TTL
├── probes.rs       conversa de aplicação por serviço (HTTP, SSH, SMB, SNMP, RDP, ...)
├── tls_probe.rs    handshake TLS e inspeção de certificado
├── fingerprints.rs identificação de produto/versão e base de regras de CVE
├── vulndb.rs       cliente do NVD com cache em disco
├── targets.rs      resolução de alvos (IP/CIDR/lista/arquivo) e exclusões
└── report.rs       renderização em texto/JSON/Markdown/HTML
```

## Limitações conhecidas

- A base de CVEs embutida (`fingerprints.rs`) foi escrita a partir de conhecimento geral,
  **não verificada diretamente contra o NVD/MITRE**; use `--online` para checagem real.
- Os probes de **MSSQL** e **MongoDB** foram implementados estritamente pela especificação
  do protocolo, com testes unitários de round-trip, mas **sem um servidor real para
  validação ao vivo** (não há implementação open-source do MSSQL, e não havia um MongoDB
  disponível no ambiente de desenvolvimento). O probe de **RDP** foi validado ao vivo contra
  um servidor `xrdp` real, nos dois cenários (negociação segura e modo legado inseguro).
- `--syn` e `--discover-method arp` funcionam apenas em Linux com root/`CAP_NET_RAW`, e
  `--syn` só cobre IPv4.
- A GUI não tem autenticação: ela assume que só processos confiáveis da própria máquina
  alcançam a porta em que escuta.
- `--shodan`/`--virustotal` foram validados só contra um servidor local que imita o formato
  de resposta documentado de cada API, não contra os serviços reais (sem rede liberada para
  eles neste ambiente de desenvolvimento); a interpretação da resposta real pode exigir
  ajuste. `--metasploit` e `--zap` já foram validados ao vivo contra um `msfrpcd` e um ZAP
  de verdade (veja `lab/`) — essas validações pegaram e corrigiram dois bugs reais: o
  `msfrpcd` codifica texto como MessagePack "bin", não "str"; e a checagem de "é HTTP(S)?"
  olhava o nome do serviço (`r.service`), que vira "nginx 1.19.10" quando o produto é
  identificado e por isso nunca batia — `--burp` tinha exatamente o mesmo segundo bug,
  corrigido ao mesmo tempo, embora sem uma instância real para confirmar o restante do
  fluxo. `--burp` continua **sem validação ao vivo possível**: é software comercial, sem
  imagem redistribuível para o laboratório. Nenhuma dessas cinco integrações derruba a
  varredura inteira se a configuração estiver ausente/errada: o erro fica só na porta
  afetada. Não foram integrados, por não se aplicarem a um scanner de rede: Semgrep (análise
  estática de código, sem alvo de rede aqui) e CVE via MCP (já coberto pelo `--online` contra
  o NVD real); e Kali, por não ser uma API e sim ferramentas de linha de comando que
  duplicariam o que o próprio Víbora já faz.

## Testes

```bash
cargo test --release
cargo clippy --release
```

### Laboratório Docker

Um `docker compose` com serviços de propósito inseguros (FTP, SSH, MySQL, Redis, HTTP(S),
SMB e um `msfrpcd` real) para testar o Víbora contra alvos de verdade. Veja [lab/](lab/).

```bash
cd lab && docker compose up -d --build
```

## Changelog

Veja [CHANGELOG.md](CHANGELOG.md) para o histórico de versões.

## Licença

[MIT](LICENSE).
