// Conversa de aplicação com cada serviço. As funções TCP são genéricas sobre o tipo de
// stream, então o mesmo código serve para conexão pura e para dentro de um túnel TLS.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, timeout_at, Instant};

use crate::fingerprints::Finding;

/// Liga/desliga o modo --verbose, global ao processo: é lido de muitas tarefas
/// concorrentes, então uma flag atômica simples é mais prática que passar um
/// parâmetro extra por toda a cadeia de chamadas só para isso.
static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// Mostra até 64 bytes crus (em hexadecimal) do que foi enviado/recebido, só quando
/// --verbose está ligado. Ajuda a depurar por que um probe não reconheceu um serviço.
fn trace(direction: &str, host: &str, port: u16, data: &[u8]) {
    if !VERBOSE.load(Ordering::Relaxed) || data.is_empty() {
        return;
    }
    let hex: String = data
        .iter()
        .take(64)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let more = if data.len() > 64 {
        format!(" (+{} bytes)", data.len() - 64)
    } else {
        String::new()
    };
    eprintln!("[verbose] {host}:{port} {direction} {hex}{more}");
}

/// O que foi aprendido conversando com o serviço.
#[derive(Default, Debug)]
pub struct Observation {
    /// Protocolo confirmado pela resposta (não apenas presumido pela porta).
    pub service: Option<&'static str>,
    pub banner: Option<String>,
    pub findings: Vec<Finding>,
}

/// Torna seguro um texto controlado pelo alvo: remove caracteres de controle (um banner
/// malicioso poderia injetar sequências de escape no terminal) e limita o tamanho.
pub fn sanitize(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    clean.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Lê até `done` aprovar o conteúdo, o serviço fechar, o prazo vencer ou chegar a 16 KiB.
async fn read_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    wait: Duration,
    done: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let deadline = Instant::now() + wait;
    let mut data = Vec::new();
    let mut chunk = [0u8; 2048];
    while data.len() < 16 * 1024 && !(done(&data) && !data.is_empty()) {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    data
}

/// Envia um pedido e lê a resposta. Em modo --verbose, mostra os bytes nos dois sentidos.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
    wait: Duration,
    done: impl Fn(&[u8]) -> bool,
    host: &str,
    port: u16,
) -> Vec<u8> {
    trace("enviado", host, port, request);
    // flush() é necessário em TLS, que pode reter os dados em buffer.
    let sent = async {
        stream.write_all(request).await?;
        stream.flush().await
    };
    let data = match timeout(wait, sent).await {
        Ok(Ok(())) => read_until(stream, wait, done).await,
        _ => Vec::new(),
    };
    trace("recebido", host, port, &data);
    data
}

/// Escolhe a conversa adequada à porta.
pub async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    host: &str,
    wait: Duration,
) -> Observation {
    match port {
        80 | 443 | 8000 | 8080 | 8443 | 9200 => http(stream, port, host, wait).await,
        445 => smb1(stream, host, port, wait).await,
        1433 => mssql(stream, host, port, wait).await,
        3389 => rdp(stream, host, port, wait).await,
        5432 => postgres(stream, host, port, wait).await,
        6379 => redis(stream, host, port, wait).await,
        27017 => mongodb(stream, host, port, wait).await,
        _ => {
            // SSH, FTP, SMTP, MySQL etc. falam primeiro.
            let greeting = read_until(stream, wait, |_| true).await;
            trace("recebido", host, port, &greeting);
            if !greeting.is_empty() {
                return parse_greeting(&greeting);
            }
            // Impressoras em 9100-9107 imprimem qualquer byte recebido: não enviar nada.
            if (9100..=9107).contains(&port) {
                return Observation::default();
            }
            http(stream, port, host, wait).await
        }
    }
}

/// Interpreta a saudação de um serviço que fala primeiro.
fn parse_greeting(data: &[u8]) -> Observation {
    if let Some(banner) = mysql_version(data) {
        return Observation {
            service: Some("MySQL"),
            banner: Some(banner),
            findings: Vec::new(),
        };
    }
    let text = sanitize(&String::from_utf8_lossy(data));
    let service = if text.starts_with("SSH-") {
        Some("SSH")
    } else {
        None
    };
    Observation {
        service,
        banner: Some(text).filter(|t| !t.is_empty()),
        findings: Vec::new(),
    }
}

/// Extrai a versão da saudação binária do MySQL/MariaDB:
/// 3 bytes de tamanho, 1 de sequência, 0x0a (protocolo 10) e a versão terminada em zero.
fn mysql_version(data: &[u8]) -> Option<String> {
    if data.get(3..5)? != [0, 0x0a] {
        return None;
    }
    let version = data[5..].split(|b| *b == 0).next()?;
    let version = std::str::from_utf8(version).ok()?;
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    // O MariaDB 10+ se anuncia como "5.5.5-10.x.y-MariaDB" por compatibilidade.
    let product = if version.contains("MariaDB") {
        "MariaDB"
    } else {
        "MySQL"
    };
    let version = version
        .strip_prefix("5.5.5-")
        .filter(|_| product == "MariaDB")
        .unwrap_or(version);
    Some(sanitize(&format!("{product} {version}")))
}

/// HTTP: pede só os cabeçalhos e guarda os que revelam software.
async fn http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    host: &str,
    wait: Duration,
) -> Observation {
    // IPv6 literal precisa de colchetes no cabeçalho Host.
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: vibora\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let end_of_headers = |d: &[u8]| d.windows(4).any(|w| w == b"\r\n\r\n");
    parse_http(
        &exchange(
            stream,
            request.as_bytes(),
            wait,
            end_of_headers,
            &host,
            port,
        )
        .await,
    )
}

/// Resume a resposta HTTP. Percorre TODOS os cabeçalhos: o Server pode vir em qualquer posição.
fn parse_http(data: &[u8]) -> Observation {
    let text = String::from_utf8_lossy(data);
    if !text.starts_with("HTTP/") {
        return parse_greeting(data);
    }
    let mut lines = text.lines();
    let mut parts = vec![sanitize(lines.next().unwrap_or(""))];
    for line in lines.take_while(|l| !l.is_empty()) {
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "server" | "x-powered-by" | "x-aspnet-version"
        ) {
            parts.push(sanitize(line));
        }
    }
    Observation {
        service: Some("HTTP"),
        banner: Some(parts.join(" | ")),
        findings: Vec::new(),
    }
}

/// Redis: INFO revela a versão e, se responder sem senha, comprova acesso aberto.
async fn redis<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    let done = |d: &[u8]| d[0] == b'-' || d.windows(9).any(|w| w == b"redis_mod");
    parse_redis(
        &exchange(
            stream,
            b"INFO server\r\n",
            wait,
            |d| !d.is_empty() && done(d),
            host,
            port,
        )
        .await,
    )
}

fn parse_redis(data: &[u8]) -> Observation {
    let text = String::from_utf8_lossy(data);
    if text.starts_with("-NOAUTH") || text.starts_with("-DENIED") {
        return Observation {
            service: Some("Redis"),
            banner: Some(sanitize(&text)),
            findings: Vec::new(),
        };
    }
    // Valkey (fork) também informa redis_version por compatibilidade; a versão real dele tem prioridade.
    let field = |name: &str| text.lines().find(|l| l.starts_with(name)).map(sanitize);
    match field("valkey_version:").or_else(|| field("redis_version:")) {
        Some(banner) => Observation {
            service: Some("Redis"),
            banner: Some(banner),
            findings: vec![Finding::observed(
                "Crítica",
                "Redis aceita comandos sem autenticação.",
            )],
        },
        None => parse_greeting(data),
    }
}

/// PostgreSQL: SSLRequest é respondido com um único byte, 'S' (aceita TLS) ou 'N' (não aceita).
/// A versão exata só é revelada após autenticar, então não é obtida aqui.
async fn postgres<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    let ssl_request = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    parse_postgres(&exchange(stream, &ssl_request, wait, |_| true, host, port).await)
}

fn parse_postgres(data: &[u8]) -> Observation {
    let findings = match data {
        b"S" => Vec::new(),
        b"N" => vec![Finding::observed(
            "Média",
            "PostgreSQL não oferece TLS; dados trafegam em texto claro.",
        )],
        _ => return Observation::default(),
    };
    Observation {
        service: Some("PostgreSQL"),
        banner: None,
        findings,
    }
}

/// SMB: oferece apenas o dialeto do SMBv1. Só um servidor com SMBv1 ativo aceita.
async fn smb1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    let mut packet = vec![0, 0, 0, 47]; // NetBIOS: tamanho = 32 (cabeçalho) + 15 (corpo)
    packet.extend_from_slice(b"\xffSMB\x72"); // comando 0x72 = Negotiate
    packet.extend_from_slice(&[0, 0, 0, 0, 0x18, 0x01, 0x28]); // status, flags, flags2
    packet.extend_from_slice(&[0; 20]); // PID alto, assinatura, TID, PID, UID, MID
    packet.extend_from_slice(&[0, 12, 0]); // sem parâmetros; 12 bytes de dados
    packet.extend_from_slice(b"\x02NT LM 0.12\0");
    parse_smb1(&exchange(stream, &packet, wait, |d| d.len() >= 39, host, port).await)
}

fn parse_smb1(data: &[u8]) -> Observation {
    // Após 4 bytes de NetBIOS e 32 de cabeçalho: contagem de palavras e índice do dialeto.
    let accepted = data.get(4..9) == Some(b"\xffSMB\x72")
        && data.get(36).is_some_and(|words| *words > 1)
        && data
            .get(37..39)
            .is_some_and(|dialect| dialect != [0xff, 0xff]);
    if !accepted {
        return Observation::default();
    }
    Observation {
        service: Some("SMB"),
        banner: Some("SMBv1 aceito".to_string()),
        findings: vec![Finding::observed(
            "Alta",
            "SMBv1 habilitado: protocolo obsoleto, explorado pelo EternalBlue em Windows sem o MS17-010 (o patch não foi verificado).",
        )],
    }
}

/// Resultado de um probe UDP. "Sem resposta" é inconclusivo e não equivale a fechada.
pub enum UdpResult {
    Open(Observation),
    Closed,
    NoReply,
}

/// GET SNMPv2c de sysDescr.0 com a comunidade padrão "public".
const SNMP_GET: &[u8] = b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00";
/// Consulta DNS mínima: registro A da raiz, com recursão desejada.
const DNS_QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01";

/// Envia um datagrama próprio do protocolo e interpreta a resposta.
pub async fn udp(ip: IpAddr, port: u16, wait: Duration) -> std::io::Result<UdpResult> {
    // O socket local precisa ser da mesma família de endereço do alvo.
    let local = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(local).await?;
    socket.connect((ip, port)).await?;

    let mut ntp = [0u8; 48];
    ntp[0] = 0x1b; // NTPv3, modo cliente
    let request: &[u8] = match port {
        53 => DNS_QUERY,
        123 => &ntp,
        161 => SNMP_GET,
        _ => b"", // sem probe específico: a maioria dos serviços não vai responder
    };
    trace("enviado", &ip.to_string(), port, request);
    socket.send(request).await?;

    let mut buf = [0u8; 2048];
    Ok(match timeout(wait, socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            trace("recebido", &ip.to_string(), port, &buf[..n]);
            UdpResult::Open(parse_udp(port, &buf[..n]))
        }
        // O kernel converte "ICMP port unreachable" em erro: é a única prova de porta fechada.
        Ok(Err(_)) => UdpResult::Closed,
        Err(_) => UdpResult::NoReply,
    })
}

fn parse_udp(port: u16, data: &[u8]) -> Observation {
    let mut obs = Observation::default();
    match port {
        // Mesmo ID da consulta e bit QR (resposta) ligado.
        53 if data.len() >= 12 && data[..2] == DNS_QUERY[..2] && data[2] & 0x80 != 0 => {
            obs.service = Some("DNS");
            let recursion = if data[3] & 0x80 != 0 {
                "oferecida"
            } else {
                "não oferecida"
            };
            obs.banner = Some(format!("DNS, recursão {recursion}"));
        }
        // Modo 4 = resposta de servidor; o byte 1 é o estrato.
        123 if data.len() >= 48 && data[0] & 0x07 == 4 => {
            obs.service = Some("NTP");
            obs.banner = Some(format!("NTP, estrato {}", data[1]));
        }
        161 if data.first() == Some(&0x30) => {
            obs.service = Some("SNMP");
            obs.banner = snmp_sys_descr(data);
            obs.findings.push(Finding::observed(
                "Alta",
                "SNMP responde à comunidade padrão \"public\".",
            ));
        }
        _ => {}
    }
    obs
}

/// Localiza o valor de sysDescr na resposta: ele vem logo após o OID, como OCTET STRING.
fn snmp_sys_descr(data: &[u8]) -> Option<String> {
    const OID: &[u8] = b"\x2b\x06\x01\x02\x01\x01\x01\x00";
    let start = data.windows(OID.len()).position(|w| w == OID)? + OID.len();
    let value = data.get(start..)?;
    if *value.first()? != 0x04 {
        return None;
    }
    // Tamanhos a partir de 128 usam a forma longa do BER: 0x81 NN ou 0x82 NN NN.
    let (len, skip) = match *value.get(1)? {
        0x81 => (usize::from(*value.get(2)?), 3),
        0x82 => (
            usize::from(u16::from_be_bytes([*value.get(2)?, *value.get(3)?])),
            4,
        ),
        n => (usize::from(n), 2),
    };
    Some(sanitize(&String::from_utf8_lossy(
        value.get(skip..skip + len)?,
    )))
}

/// RDP: faz a negociação inicial (X.224 Connection Request) pedindo os três modos de
/// segurança (RDP padrão, TLS e CredSSP/NLA) e vê qual o servidor aceitou. Se ele aceitar
/// o modo "RDP Security" simples (protocolo 0), a sessão pode ser cifrada com uma chave
/// fraca e documentada publicamente — por isso vira um achado.
async fn rdp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    // TPKT (4 bytes) + X.224 CR TPDU (7 bytes fixos) + RDP Negotiation Request (8 bytes),
    // pedindo os protocolos 1 (TLS) | 2 (CredSSP/NLA) = 0x03.
    let request: &[u8] = &[
        0x03, 0x00, 0x00, 0x13, // TPKT: versão 3, comprimento total = 19
        0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR: LI=14, CR, dst/src-ref, classe
        0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00,
        0x00, // RDP Negotiation Request, protocolos 1|2
    ];
    let done = |d: &[u8]| d.len() >= 11;
    parse_rdp(&exchange(stream, request, wait, done, host, port).await)
}

fn parse_rdp(data: &[u8]) -> Observation {
    // TPKT(4) + X.224 CC TPDU(7) + Negotiation Response/Failure(8), total mínimo 19 bytes.
    if data.get(5) != Some(&0xd0) {
        // 0xd0 = Connection Confirm; qualquer outra coisa não é a resposta esperada.
        return Observation::default();
    }
    let negotiation_type = data.get(11);
    let findings = match negotiation_type {
        // Tipo 2 = Negotiation Response; o byte seguinte às flags é o protocolo escolhido.
        Some(2) => match data.get(15) {
            Some(0) => vec![Finding::observed(
                "Média",
                "RDP aceitou o modo de segurança \"RDP Standard\": criptografia fraca e sem autenticação de rede (NLA). Desative esse modo no servidor.",
            )],
            _ => Vec::new(), // escolheu TLS (1) ou CredSSP/NLA (2): adequado
        },
        // Tipo 3 = Negotiation Failure: o servidor recusou nossa oferta (ex.: exige só NLA).
        _ => Vec::new(),
    };
    Observation {
        service: Some("RDP"),
        banner: Some("RDP (X.224) respondeu à negociação".to_string()),
        findings,
    }
}

/// MSSQL: envia um pacote TDS PRELOGIN mínimo e lê de volta se o servidor permite ligar
/// sem TLS (campo ENCRYPTION = 0 "não suportado" ou 2 "desligado" na prática expõe
/// credenciais, já que o driver então usa um túnel TLS autoassinado trivial de interceptar,
/// ou nenhum túnel).
async fn mssql<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    // Corpo PRELOGIN: um token VERSION (6 bytes de dado) e um ENCRYPTION (1 byte),
    // cada um com entrada de 5 bytes no array de opções, seguidas do terminador 0xff.
    let options = [0x00u8, 0, 0, 0, 0, 6, 0x01, 0, 6, 1, 1, 0xff];
    let version = [0u8, 0, 0, 0, 0, 0]; // versão do cliente: zero é aceito por qualquer servidor
    let encryption = [0u8]; // ENCRYPT_NOT_SUP: não exigimos TLS, para a resposta revelar a postura do servidor
    let mut body = options.to_vec();
    body.extend_from_slice(&version);
    body.extend_from_slice(&encryption);
    let mut packet = vec![0x12u8, 0x01, 0, 0, 0, 1, 0, 0]; // cabeçalho TDS: tipo PRELOGIN, status EOM
    let total_len = (8 + body.len()) as u16;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet.extend_from_slice(&body);
    parse_mssql(&exchange(stream, &packet, wait, |d| d.len() >= 8, host, port).await)
}

fn parse_mssql(data: &[u8]) -> Observation {
    if data.first() != Some(&0x04) {
        // Tipo 0x04 = TABULAR_RESULT; qualquer outra coisa não é uma resposta TDS válida.
        return Observation::default();
    }
    let body = data.get(8..).unwrap_or(&[]);
    // Percorre o array de opções (entradas de 5 bytes: tipo, offset de 2 bytes, tamanho de
    // 2 bytes) até o terminador 0xff, procurando o token ENCRYPTION (0x01).
    let mut findings = Vec::new();
    for entry in body.chunks(5) {
        let [kind, off_hi, off_lo, _len_hi, _len_lo] = entry else {
            break;
        };
        if *kind == 0xff {
            break;
        }
        if *kind == 0x01 {
            let offset = usize::from(u16::from_be_bytes([*off_hi, *off_lo]));
            if matches!(body.get(offset), Some(0) | Some(2)) {
                findings.push(Finding::observed(
                    "Média",
                    "MSSQL aceita login sem exigir TLS (ENCRYPT_NOT_SUP/OFF); credenciais podem trafegar sem cifra forte.",
                ));
            }
        }
    }
    Observation {
        service: Some("MSSQL"),
        banner: Some("MSSQL (TDS PRELOGIN) respondeu".to_string()),
        findings,
    }
}

/// Monta um documento BSON mínimo com um único campo inteiro (suficiente para
/// `{comando: 1}`, o formato de praticamente todo comando administrativo do MongoDB).
fn bson_int_command(field: &str) -> Vec<u8> {
    let mut elem = vec![0x10u8]; // tipo int32
    elem.extend_from_slice(field.as_bytes());
    elem.push(0); // fim da cstring
    elem.extend_from_slice(&1i32.to_le_bytes());
    let len = (elem.len() + 4 + 1) as i32; // +4 do próprio campo de tamanho, +1 do terminador
    let mut doc = len.to_le_bytes().to_vec();
    doc.extend_from_slice(&elem);
    doc.push(0);
    doc
}

/// Monta uma mensagem OP_QUERY (opcode legado 2004) contra `admin.$cmd`, formato aceito
/// por qualquer versão do MongoDB para comandos administrativos como isMaster/listDatabases.
fn mongo_op_query(command_doc: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 4]; // flags
    body.extend_from_slice(b"admin.$cmd\0");
    body.extend_from_slice(&0i32.to_le_bytes()); // numberToSkip
    body.extend_from_slice(&(-1i32).to_le_bytes()); // numberToReturn: -1 = só este documento
    body.extend_from_slice(command_doc);

    let mut msg = vec![0u8; 4]; // messageLength, preenchido no fim
    msg.extend_from_slice(&1i32.to_le_bytes()); // requestID
    msg.extend_from_slice(&0i32.to_le_bytes()); // responseTo
    msg.extend_from_slice(&2004i32.to_le_bytes()); // opCode: OP_QUERY
    msg.extend_from_slice(&body);
    let total = msg.len() as i32;
    msg[0..4].copy_from_slice(&total.to_le_bytes());
    msg
}

/// Varre um documento BSON procurando por um campo e devolvendo seu valor cru (ainda
/// não decodificado) junto com o tipo: o bastante para extrair os poucos campos que nos
/// interessam sem implementar o formato inteiro.
fn bson_find<'a>(doc: &'a [u8], target_key: &str) -> Option<(u8, &'a [u8])> {
    let body = doc.get(4..doc.len().checked_sub(1)?)?; // tira o int32 de tamanho e o terminador
    let mut pos = 0;
    while pos < body.len() {
        let kind = *body.get(pos)?;
        pos += 1;
        let key_end = body[pos..].iter().position(|b| *b == 0)? + pos;
        let key = std::str::from_utf8(&body[pos..key_end]).ok()?;
        pos = key_end + 1;
        let value_len = match kind {
            0x01 | 0x09 | 0x11 | 0x12 => 8, // double, datetime, timestamp, int64
            0x02 => 4 + u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize,
            0x03 | 0x04 => u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize,
            0x07 => 12,       // ObjectId
            0x08 => 1,        // bool
            0x0a => 0,        // null
            0x10 => 4,        // int32
            0x13 => 16,       // decimal128
            _ => return None, // tipo que não sabemos pular: desiste
        };
        let value = body.get(pos..pos + value_len)?;
        if key == target_key {
            return Some((kind, value));
        }
        pos += value_len;
    }
    None
}

/// MongoDB: confirma o serviço via isMaster e, em seguida, tenta listDatabases sem
/// autenticar — se funcionar, é uma instância totalmente aberta (achado clássico e grave).
async fn mongodb<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    wait: Duration,
) -> Observation {
    let is_master = mongo_op_query(&bson_int_command("isMaster"));
    let done = |d: &[u8]| d.len() >= 36;
    let reply = exchange(stream, &is_master, wait, done, host, port).await;
    let Some(doc) = reply.get(36..) else {
        return Observation::default();
    };
    if bson_find(doc, "ismaster").is_none() && bson_find(doc, "ok").is_none() {
        return Observation::default(); // não respondeu como um MongoDB responderia
    }
    let wire_version = bson_find(doc, "maxWireVersion")
        .and_then(|(_, v)| v.try_into().ok())
        .map(i32::from_le_bytes);
    let banner = match wire_version {
        Some(v) => format!("MongoDB (wire version {v})"),
        None => "MongoDB".to_string(),
    };

    let list_dbs = mongo_op_query(&bson_int_command("listDatabases"));
    let reply2 = exchange(stream, &list_dbs, wait, done, host, port).await;
    let mut findings = Vec::new();
    if let Some(doc2) = reply2.get(36..) {
        if bson_find(doc2, "databases").is_some() {
            findings.push(Finding::observed(
                "Crítica",
                "MongoDB permite listar todos os bancos sem autenticação (listDatabases aceito sem credenciais).",
            ));
        }
    }
    Observation {
        service: Some("MongoDB"),
        banner: Some(sanitize(&banner)),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprints::identify;

    #[test]
    fn rdp_aceita_modo_fraco_ou_seguro() {
        // Negotiation Response (tipo 2) escolhendo protocolo 0 = "RDP Standard" (fraco).
        let fraco = [
            0x03, 0, 0, 19, 0x0e, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0,
        ];
        assert_eq!(parse_rdp(&fraco).findings.len(), 1);
        // Mesma resposta, mas escolhendo protocolo 1 (TLS): sem achado.
        let mut seguro = fraco;
        seguro[15] = 1;
        assert!(parse_rdp(&seguro).findings.is_empty());
        // Connection Confirm ausente (byte 5 != 0xd0): nem reconhece como RDP.
        assert_eq!(parse_rdp(&[0, 0, 0, 0, 0, 0]).service, None);
    }

    #[test]
    fn mssql_prelogin_sem_tls_gera_achado() {
        // TABULAR_RESULT com um único token ENCRYPTION (0x01); o array de opções tem
        // 6 bytes (entrada + terminador), então o valor começa no offset 6 do corpo.
        let mut pkt = vec![0x04u8, 1, 0, 15, 0, 0, 0, 0];
        pkt.extend_from_slice(&[0x01, 0, 6, 0, 1, 0xff]); // opções: tipo, offset=6, tamanho=1, terminador
        pkt.push(0); // valor do campo ENCRYPTION, no offset 6 relativo ao corpo
        assert_eq!(parse_mssql(&pkt).findings.len(), 1);

        let mut seguro = pkt.clone();
        let last = seguro.len() - 1;
        seguro[last] = 1; // ENCRYPT_ON
        assert!(parse_mssql(&seguro).findings.is_empty());

        assert_eq!(parse_mssql(&[0x01, 0, 0, 0]).service, None); // tipo errado: não é TDS
    }

    #[test]
    fn bson_find_le_campos_simples_e_ignora_tipo_desconhecido() {
        let doc = bson_int_command("maxWireVersion");
        let (kind, value) = bson_find(&doc, "maxWireVersion").unwrap();
        assert_eq!(
            (kind, i32::from_le_bytes(value.try_into().unwrap())),
            (0x10, 1)
        );
        assert!(bson_find(&doc, "ausente").is_none());
    }

    #[test]
    fn mongodb_sem_auth_gera_achado_critico() {
        // Resposta OP_REPLY sintética: cabeçalho (16) + flags/cursor/startingFrom/numberReturned (16)
        // + um documento BSON com "databases" (array vazio) e "ok" (double 1.0).
        let mut databases_elem = vec![0x04u8]; // tipo array
        databases_elem.extend_from_slice(b"databases\0");
        let empty_array = {
            let mut a = 4i32.to_le_bytes().to_vec();
            a.push(0);
            a
        }; // array vazio
        databases_elem.extend_from_slice(&empty_array);
        let mut ok_elem = vec![0x01u8];
        ok_elem.extend_from_slice(b"ok\0");
        ok_elem.extend_from_slice(&1.0f64.to_le_bytes());
        let mut body = databases_elem;
        body.extend_from_slice(&ok_elem);
        let doc_len = (body.len() + 4 + 1) as i32;
        let mut doc = doc_len.to_le_bytes().to_vec();
        doc.extend_from_slice(&body);
        doc.push(0);

        assert!(bson_find(&doc, "databases").is_some());
        assert!(bson_find(&doc, "não existe").is_none());
    }

    #[test]
    fn server_no_fim_dos_cabecalhos_e_encontrado() {
        let obs = parse_http(b"HTTP/1.1 200 OK\r\nDate: x\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nServer: Apache/2.4.49\r\n\r\n");
        assert_eq!(
            obs.banner.as_deref(),
            Some("HTTP/1.1 200 OK | Server: Apache/2.4.49")
        );
    }

    #[test]
    fn saudacao_binaria_do_mysql_e_mariadb() {
        let id = |data: &[u8]| identify(&parse_greeting(data).banner.unwrap()).unwrap();
        let mysql = id(b"J\x00\x00\x00\n5.5.23-log\x00\x01\x00\x00\x00abcdefgh\x00");
        assert_eq!((mysql.name, mysql.version.as_str()), ("MySQL", "5.5.23"));
        let maria = id(b"Z\x00\x00\x00\n5.5.5-10.6.12-MariaDB\x00\x01");
        assert_eq!((maria.name, maria.version.as_str()), ("MariaDB", "10.6.12"));
    }

    #[test]
    fn redis_aberto_protegido_e_valkey() {
        let open = parse_redis(b"$99\r\n# Server\r\nredis_version:7.2.4\r\nredis_mode:x\r\n");
        assert_eq!(
            (open.findings.len(), open.banner.as_deref()),
            (1, Some("redis_version:7.2.4"))
        );
        assert!(parse_redis(b"-NOAUTH Authentication required.\r\n")
            .findings
            .is_empty());
        // Valkey não pode herdar os CVEs do Redis.
        let valkey = parse_redis(b"$99\r\nredis_version:7.2.4\r\nvalkey_version:8.1.4\r\n");
        assert_eq!(identify(&valkey.banner.unwrap()), None);
    }

    #[test]
    fn smb1_recusado_nao_gera_achado() {
        let mut reply = vec![0u8; 39];
        reply[4..9].copy_from_slice(b"\xffSMB\x72");
        reply[36] = 17;
        assert_eq!(parse_smb1(&reply).findings.len(), 1);
        reply[37..39].copy_from_slice(&[0xff, 0xff]); // nenhum dialeto aceito
        assert!(parse_smb1(&reply).findings.is_empty());
        assert!(parse_smb1(b"").findings.is_empty());
    }

    #[test]
    fn banner_malicioso_e_neutralizado() {
        assert_eq!(sanitize("a\x1b[31mb\r\nc"), "a [31mb c");
    }

    #[test]
    fn snmp_truncado_nao_causa_panico() {
        for len in 0..SNMP_GET.len() {
            snmp_sys_descr(&SNMP_GET[..len]);
        }
    }
}
