// Motor de varredura: distribui as tentativas (host, porta) com concorrência e ritmo
// limitados, conversa com o que estiver aberto e contabiliza o que ficou inconclusivo.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{interval, timeout, Interval, MissedTickBehavior};

use crate::fingerprints::{identify, known_vulns, well_known_service, CustomRule, Finding};
use crate::icmp;
use crate::probes::{self, Observation, UdpResult};
use crate::synscan::{SynResult, SynScanner};
use crate::targets::Target;
use crate::tls_probe::{self, TlsInfo};
use crate::vulndb::{Nvd, OnlineVuln};

/// Uma porta aberta e tudo o que se descobriu sobre ela.
#[derive(Serialize, Clone)]
pub struct PortResult {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub port: u16,
    pub protocol: &'static str,
    /// Produto e versão, protocolo confirmado ou presunção pela porta.
    pub service: String,
    /// CPE com versão, presente só quando o produto foi identificado.
    pub cpe: Option<String>,
    pub banner: Option<String>,
    pub tls: Option<TlsInfo>,
    /// Motivo da falha do handshake em uma porta que deveria falar TLS.
    pub tls_error: Option<String>,
    pub os_guess: Option<String>,
    pub findings: Vec<Finding>,
    pub online_vulns: Vec<OnlineVuln>,
    /// Preenchido quando a consulta online falhou (lista vazia não significaria "sem CVE").
    pub online_error: Option<String>,
    /// Módulos do Metasploit encontrados por `module.search` para este serviço (ver
    /// `src/msf.rs` — experimental, não validado contra um `msfrpcd` real).
    pub msf_exploits: Vec<crate::msf::MsfExploit>,
    pub msf_error: Option<String>,
    /// Identificador (não a URL completa, que conteria a chave de API — ver
    /// `src/burp.rs::task_id_from_location`) de uma varredura ativa do Burp disparada
    /// contra esta porta (experimental, não validado contra uma instância real).
    pub burp_scan: Option<String>,
    pub burp_error: Option<String>,
    /// URL de acompanhamento de uma varredura ativa do OWASP ZAP disparada contra esta
    /// porta (ver `src/zap.rs` — validado ao vivo contra um ZAP real, veja `lab/`).
    pub zap_scan: Option<String>,
    pub zap_error: Option<String>,
}

/// Contagem do que NÃO resultou em porta aberta, para o relatório não parecer mais
/// conclusivo do que é.
#[derive(Serialize, Default, Clone, Debug)]
pub struct Stats {
    pub closed: usize,
    pub tcp_no_reply: usize,
    pub udp_no_reply: usize,
    /// Tentativas que falharam na máquina local (ex.: limite de arquivos abertos).
    pub local_errors: usize,
}

/// Resultado completo da execução.
#[derive(Serialize, Default)]
pub struct Report {
    pub ports: Vec<PortResult>,
    pub stats: Stats,
    pub warnings: Vec<String>,
    /// Enriquecimento opcional (Shodan/VirusTotal) por host, preenchido por `pipeline.rs`
    /// quando pedido; vazio quando nenhuma das duas fontes foi ligada.
    pub host_intel: Vec<crate::intel::HostIntel>,
}

/// Parâmetros da varredura, montados em main.rs.
/// Método usado por `--discover` (CLI) ou pela GUI para decidir quais hosts estão vivos
/// antes de varrer portas. Vive aqui (não em main.rs) para que `pipeline.rs` e `gui.rs`
/// também o usem sem depender da definição de argumentos da CLI.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, serde::Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum DiscoverKind {
    Ping,
    Arp,
}

pub struct ScanConfig {
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub concurrency: usize,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub retries: u32,
    pub tls: bool,
    pub pacer: Pacer,
    /// Regras de CVE carregadas de --rules-file, complementares à base embutida.
    pub custom_rules: Vec<CustomRule>,
    /// Presente quando --syn foi pedido e o socket raw pôde ser criado (requer root).
    pub syn_scanner: Option<SynScanner>,
}

/// Limitador de ritmo global: todas as tarefas compartilham o mesmo relógio, então o
/// limite vale para a varredura inteira, qualquer que seja a concorrência. Cada espera
/// tem uma variação aleatória de até 30% para não gerar um padrão de tráfego perfeitamente
/// regular, que é um dos sinais mais simples que um IDS usa para notar uma varredura.
pub struct Pacer(Option<(Mutex<Interval>, Duration)>);

impl Pacer {
    /// `per_second` = 0 desativa o limite.
    pub fn new(per_second: u32) -> Self {
        Pacer((per_second > 0).then(|| {
            let base = Duration::from_secs(1) / per_second;
            let mut ticks = interval(base);
            // Delay: após uma pausa, não dispara rajada para "compensar" o atraso.
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            (Mutex::new(ticks), base)
        }))
    }

    /// Espera a vez da próxima tentativa, mais um atraso aleatório (jitter).
    async fn wait(&self) {
        if let Some((ticks, base)) = &self.0 {
            ticks.lock().await.tick().await;
            // XOR com o próprio endereço da task como fonte de aleatoriedade barata;
            // não precisa ser forte, só o bastante para quebrar o padrão regular.
            let salt = (&ticks as *const _ as u64).wrapping_mul(2_654_435_761);
            let jitter = base.mul_f64(0.3 * (salt % 1000) as f64 / 1000.0);
            tokio::time::sleep(jitter).await;
        }
    }
}

/// Desfecho de uma tentativa.
enum Outcome {
    Open(Box<PortResult>),
    Closed,
    TcpNoReply,
    UdpNoReply,
    LocalError(io::Error),
}

/// Reconhece erros causados pela máquina local, e não pelo alvo.
fn is_local_error(e: &io::Error) -> bool {
    // ENFILE, EMFILE, EADDRNOTAVAIL, ENOBUFS (Linux) e WSAEMFILE (Windows).
    matches!(e.raw_os_error(), Some(23 | 24 | 99 | 105 | 10024))
}

/// Varre todas as combinações de alvo e porta.
pub async fn scan(targets: &[Target], cfg: &ScanConfig) -> Report {
    let tcp = cfg.tcp_ports.iter().map(|p| (*p, "tcp"));
    let udp = cfg.udp_ports.iter().map(|p| (*p, "udp"));
    let ports: Vec<(u16, &'static str)> = tcp.chain(udp).collect();

    // Iterador preguiçoso: as combinações não ocupam memória antes de serem usadas.
    // A porta fica no laço externo para espalhar a carga entre os hosts.
    // Cada combinação carrega seu próprio clone de `Target` (em vez de uma referência
    // emprestada): isso evita closures com lifetime inferida que o verificador de tipos
    // não consegue generalizar quando o chamador (como a API da GUI) exige Future: Send
    // + 'static — um limite conhecido do solver de traits com closures em cadeias de
    // combinadores de Stream.
    let jobs: Vec<(Target, (u16, &'static str))> = ports
        .iter()
        .flat_map(|port| targets.iter().map(move |target| (target.clone(), *port)))
        .collect();
    let mut outcomes = stream::iter(jobs)
        .map(
            |(target, (port, protocol)): (Target, (u16, &'static str))| async move {
                if protocol == "tcp" {
                    scan_tcp(&target, port, cfg).await
                } else {
                    scan_udp(&target, port, cfg).await
                }
            },
        )
        .buffer_unordered(cfg.concurrency);

    let mut report = Report::default();
    while let Some(outcome) = outcomes.next().await {
        match outcome {
            Outcome::Open(result) => report.ports.push(*result),
            Outcome::Closed => report.stats.closed += 1,
            Outcome::TcpNoReply => report.stats.tcp_no_reply += 1,
            Outcome::UdpNoReply => report.stats.udp_no_reply += 1,
            Outcome::LocalError(e) => {
                if report.stats.local_errors == 0 {
                    report.warnings.push(format!(
                        "tentativas falharam nesta máquina ({e}); resultado incompleto, reduza --concurrency"
                    ));
                }
                report.stats.local_errors += 1;
            }
        }
    }
    // Ordena pelo IP numérico (10.0.0.2 antes de 10.0.0.10) e depois pela porta.
    report.ports.sort_by(|a, b| {
        (a.ip, &a.hostname, a.port, a.protocol).cmp(&(b.ip, &b.hostname, b.port, b.protocol))
    });
    report
}

/// Tenta a conexão TCP, repetindo apenas quando o tempo esgota. Com --syn, usa o SYN
/// scan: mais rápido, mas sem conexão de verdade, então sem banner/TLS/protocolo.
async fn scan_tcp(target: &Target, port: u16, cfg: &ScanConfig) -> Outcome {
    if let Some(syn) = &cfg.syn_scanner {
        let IpAddr::V4(ipv4) = target.ip else {
            return Outcome::LocalError(io::Error::other("--syn só cobre IPv4"));
        };
        // Um SYN perdido não distingue "fechada" de "sem resposta ainda"; por segurança,
        // só decide "fechada" depois de repetir, como no connect scan.
        for _ in 0..=cfg.retries {
            cfg.pacer.wait().await;
            if syn.probe(ipv4, port, cfg.connect_timeout).await == SynResult::Open {
                let obs = Observation::default();
                return Outcome::Open(Box::new(build_result(
                    target,
                    port,
                    "tcp",
                    obs,
                    &cfg.custom_rules,
                )));
            }
        }
        return Outcome::Closed;
    }
    for _ in 0..=cfg.retries {
        cfg.pacer.wait().await;
        match timeout(cfg.connect_timeout, TcpStream::connect((target.ip, port))).await {
            Ok(Ok(stream)) => {
                return Outcome::Open(Box::new(inspect(target, port, stream, cfg).await))
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => return Outcome::Closed,
            Ok(Err(e)) if is_local_error(&e) => return Outcome::LocalError(e),
            Ok(Err(_)) => return Outcome::TcpNoReply, // rede ou host inalcançável
            Err(_) => {}                              // tempo esgotado: tenta de novo
        }
    }
    Outcome::TcpNoReply
}

/// Conversa com uma porta TCP aberta: TLS se aplicável, depois o protocolo de aplicação.
async fn inspect(target: &Target, port: u16, stream: TcpStream, cfg: &ScanConfig) -> PortResult {
    let host = target
        .hostname
        .clone()
        .unwrap_or_else(|| target.ip.to_string());
    let (mut tls, mut tls_error) = (None, None);
    let mut plain = Some(stream);
    let mut obs = Observation::default();

    if cfg.tls && tls_probe::is_tls_port(port) {
        if let Some(stream) = plain.take() {
            match tls_probe::handshake(stream, &host, cfg.read_timeout).await {
                Ok((mut tunnel, info)) => {
                    obs = probes::talk(&mut tunnel, port, &host, cfg.read_timeout).await;
                    tls = Some(info);
                }
                Err(e) => {
                    tls_error = Some(e);
                    // O handshake consumiu a conexão; abre outra para tentar texto puro.
                    let retry = timeout(cfg.connect_timeout, TcpStream::connect((target.ip, port)));
                    plain = retry.await.ok().and_then(Result::ok);
                }
            }
        }
    }
    if let Some(mut stream) = plain {
        obs = probes::talk(&mut stream, port, &host, cfg.read_timeout).await;
    }

    let mut result = build_result(target, port, "tcp", obs, &cfg.custom_rules);
    if let Some(info) = &tls {
        result.findings.extend(info.findings());
    }
    result.tls = tls;
    result.tls_error = tls_error;
    result
}

/// Envia o probe UDP, repetindo porque datagramas podem se perder.
async fn scan_udp(target: &Target, port: u16, cfg: &ScanConfig) -> Outcome {
    for _ in 0..=cfg.retries {
        cfg.pacer.wait().await;
        match probes::udp(target.ip, port, cfg.read_timeout).await {
            Ok(UdpResult::Open(obs)) => {
                return Outcome::Open(Box::new(build_result(
                    target,
                    port,
                    "udp",
                    obs,
                    &cfg.custom_rules,
                )))
            }
            Ok(UdpResult::Closed) => return Outcome::Closed,
            Ok(UdpResult::NoReply) => {}
            Err(e) if is_local_error(&e) => return Outcome::LocalError(e),
            Err(_) => return Outcome::UdpNoReply,
        }
    }
    Outcome::UdpNoReply
}

/// Cruza o que foi observado com a base local e monta o resultado da porta.
fn build_result(
    target: &Target,
    port: u16,
    protocol: &'static str,
    obs: Observation,
    custom_rules: &[CustomRule],
) -> PortResult {
    let identified = obs.banner.as_deref().and_then(identify);
    let mut findings = obs.findings;
    if let Some(id) = &identified {
        findings.extend(known_vulns(id, custom_rules));
    }
    if protocol == "tcp" && port == 23 {
        findings.push(Finding::observed(
            "Alta",
            "Porta Telnet aberta: o protocolo trafega credenciais em texto claro.",
        ));
    }
    // Da informação mais forte (produto) para a mais fraca (número da porta).
    let service = match (&identified, obs.service, well_known_service(port, protocol)) {
        (Some(id), _, _) => format!("{} {}", id.name, id.version),
        (None, Some(name), _) => name.to_string(),
        (None, None, Some(name)) => format!("{name}? (presumido pela porta)"),
        (None, None, None) => "desconhecido".to_string(),
    };
    PortResult {
        ip: target.ip,
        hostname: target.hostname.clone(),
        port,
        protocol,
        service,
        cpe: identified.map(|id| id.cpe),
        banner: obs.banner,
        tls: None,
        tls_error: None,
        os_guess: None,
        findings,
        online_vulns: Vec::new(),
        online_error: None,
        msf_exploits: Vec::new(),
        msf_error: None,
        burp_scan: None,
        burp_error: None,
        zap_scan: None,
        zap_error: None,
    }
}

/// Mantém só os hosts que respondem a ping. Hosts sem resposta são contados no aviso,
/// pois podem estar ativos e apenas bloquear ICMP.
pub async fn discover(targets: Vec<Target>, cfg: &ScanConfig) -> (Vec<Target>, Vec<String>) {
    let total = targets.len();
    let mut warnings = Vec::new();
    let mut alive = HashSet::new();
    let mut pings = stream::iter(targets.clone())
        .map(|t: Target| async move {
            cfg.pacer.wait().await;
            let reply = icmp::ping(t.ip, cfg.connect_timeout).await;
            (t, reply)
        })
        .buffer_unordered(cfg.concurrency.min(256));
    while let Some((target, reply)) = pings.next().await {
        match reply {
            Ok(Some(_)) => {
                alive.insert(target.clone());
            }
            Ok(None) => {}
            Err(e) => {
                // Sem conseguir pingar não há base para descartar: varre o host mesmo assim.
                alive.insert(target.clone());
                if warnings.is_empty() {
                    warnings.push(format!(
                        "ping indisponível ({e}); hosts afetados serão varridos mesmo assim"
                    ));
                }
            }
        }
    }
    drop(pings);
    let kept: Vec<Target> = targets.into_iter().filter(|t| alive.contains(t)).collect();
    if kept.len() < total {
        warnings.push(format!(
            "{} host(s) não responderam a ping e foram pulados; podem estar ativos bloqueando ICMP",
            total - kept.len()
        ));
    }
    (kept, warnings)
}

/// Como `discover`, mas usando ARP em vez de ping: só funciona quando os alvos estão
/// na mesma rede local (sem roteador pelo meio), e exige root/CAP_NET_RAW. É mais
/// confiável que ping nesse cenário, por não depender de ICMP estar liberado no alvo.
pub async fn discover_arp(targets: Vec<Target>, cfg: &ScanConfig) -> (Vec<Target>, Vec<String>) {
    let IpAddr::V4(sample) = targets
        .first()
        .map(|t| t.ip)
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    else {
        return (
            targets,
            vec!["--discover-method arp só cobre IPv4; nenhum host foi filtrado".into()],
        );
    };
    let arp = match crate::arp::ArpScanner::new(sample) {
        Ok(a) => a,
        Err(e) => {
            return (
                targets,
                vec![format!(
                    "ARP indisponível ({e}); varrendo todos os hosts sem filtrar"
                )],
            )
        }
    };

    let total = targets.len();
    let mut alive = HashSet::new();
    let arp_ref = &arp; // referência Copy: evita mover ArpScanner para dentro de cada task
    let mut probes = stream::iter(targets.clone())
        .map(|t: Target| async move {
            cfg.pacer.wait().await;
            let alive = match t.ip {
                IpAddr::V4(ip) => arp_ref.probe(ip, cfg.connect_timeout).await,
                IpAddr::V6(_) => false,
            };
            (t, alive)
        })
        .buffer_unordered(cfg.concurrency.min(256));
    while let Some((target, is_alive)) = probes.next().await {
        if is_alive {
            alive.insert(target.clone());
        }
    }
    drop(probes);

    let mut warnings = Vec::new();
    let kept: Vec<Target> = targets.into_iter().filter(|t| alive.contains(t)).collect();
    if kept.len() < total {
        warnings.push(format!(
            "{} host(s) não responderam a ARP e foram pulados",
            total - kept.len()
        ));
    }
    (kept, warnings)
}

/// Preenche o palpite de SO com um ping por host que tenha porta aberta.
pub async fn fill_os_guess(report: &mut Report, wait: Duration) {
    let ips: BTreeSet<IpAddr> = report.ports.iter().map(|r| r.ip).collect();
    for ip in ips {
        match icmp::ping(ip, wait).await {
            Ok(Some(ttl)) => {
                for result in report.ports.iter_mut().filter(|r| r.ip == ip) {
                    result.os_guess = Some(icmp::guess_os(ttl));
                }
            }
            Ok(None) => {} // o host bloqueia ICMP: fica sem palpite
            Err(e) => {
                let warning = format!("palpite de SO indisponível: {e}");
                if !report.warnings.contains(&warning) {
                    report.warnings.push(warning);
                }
            }
        }
    }
}

/// Consulta o NVD uma vez por produto/versão distinto e distribui a resposta.
pub async fn fill_online(report: &mut Report, nvd: &Nvd) {
    let mut cache: BTreeMap<String, Result<Vec<OnlineVuln>, String>> = BTreeMap::new();
    for result in &mut report.ports {
        let Some(cpe) = &result.cpe else { continue };
        if !cache.contains_key(cpe) {
            if !cache.is_empty() {
                tokio::time::sleep(nvd.pause()).await;
            }
            cache.insert(cpe.clone(), nvd.lookup(cpe).await);
        }
        match &cache[cpe] {
            Ok(list) => result.online_vulns = list.clone(),
            Err(e) => result.online_error = Some(e.clone()),
        }
    }
}
