# Laboratório Docker do Víbora

Um `docker compose` com serviços **de propósito inseguros** (senhas fracas, sem
autenticação, versões antigas) para testar o Víbora contra alvos de verdade, sem depender
de nenhum host externo.

> [!WARNING]
> Tudo aqui é inseguro de propósito. As portas já vêm amarradas só a `127.0.0.1` — não
> exponha isso numa rede compartilhada, e derrube o laboratório (`docker compose down -v`)
> assim que terminar os testes.

## Subir o laboratório

```bash
cd lab
docker compose up -d --build
docker compose ps   # espera todos ficarem "healthy"/"running"
```

## O que cada serviço exercita

| Serviço | Porta | Recurso do Víbora |
| --- | --- | --- |
| `ftp` (vsftpd) | 21 | Identificação de serviço por banner |
| `ssh` (OpenSSH) | 2222 | Banner SSH, versão |
| `mysql` 5.7 | 3306 | Handshake binário do MySQL, `--online` (CVEs por versão) |
| `redis` (sem auth) | 6379 | Achado "Redis acessível sem autenticação" |
| `http-plain` (nginx 1.19) | 8080 | Banner HTTP, `--online` contra versão antiga |
| `http-tls` | 8443 | Inspeção de TLS: CN, emissor, autoassinado **e expirado** |
| `dvwa` | 8081 | Alvo HTTP maior, para varredura de portas/caminhos em geral |
| `smb` (Samba) | 445, 139 | Banner SMB (o Samba moderno não fala SMBv1 por padrão: não espere o achado específico de SMBv1 aqui) |
| `metasploit` (`msfrpcd`) | 55553 | **`--metasploit` contra uma instância real** |
| `zap` (OWASP ZAP) | 8090 (host) | **`--zap` contra uma instância real** |

Não há serviço de **Burp Suite**: é software comercial, sem imagem oficial redistribuível.
Para testar `--burp`, aponte `BURP_URL`/`BURP_API_KEY` para uma instância sua, com a API
REST ligada nas configurações do Burp. O `--zap` acima cumpre o mesmo papel (varredura
ativa contra uma porta HTTP/HTTPS) com um scanner open-source de verdade.

## Rodando o Víbora contra o laboratório

```bash
cd ..   # volta para a raiz do projeto
cargo build --release

./target/release/vibora 127.0.0.1 \
  -p 21,22,443,2222,3306,6379,8080,8081,8443 \
  --online

# TLS autoassinado e expirado
./target/release/vibora 127.0.0.1 -p 8443 --no-os -f text

# Redis sem autenticação (gera achado Crítico)
./target/release/vibora 127.0.0.1 -p 6379 --no-os

# Metasploit de verdade (usuário/senha do msfrpcd definidos no docker-compose.yml)
METASPLOIT_URL=https://127.0.0.1:55553/api/ \
METASPLOIT_USER=msf METASPLOIT_PASS=labsenha123 METASPLOIT_INSECURE_TLS=1 \
./target/release/vibora 127.0.0.1 -p 3306 --no-os --metasploit

# ZAP de verdade, contra a própria nginx do laboratório
ZAP_URL=http://127.0.0.1:8090 ZAP_API_KEY=labsenha123 \
./target/release/vibora 127.0.0.1 -p 8080 --no-os --zap

# Pela GUI
./target/release/vibora --gui
```

## Derrubar

```bash
cd lab
docker compose down -v
```
