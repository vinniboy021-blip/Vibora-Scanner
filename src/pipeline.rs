// Motor de varredura compartilhado entre a CLI (main.rs) e a interface web (gui.rs): resolve
// alvos/portas, monta a configuração e roda o scan, devolvendo o `Report` pronto para qualquer
// um dos dois renderizar do seu jeito (texto/HTML no terminal, JSON na API da GUI).

use std::collections::HashSet;
use std::time::Duration;

use crate::scanner::{self, DiscoverKind, Pacer, PortResult, Report, ScanConfig};
use crate::synscan::SynScanner;
use crate::{fingerprints, intel, targets, vulndb};

/// Portas TCP usadas quando nenhuma é informada.
pub const TOP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 993, 995, 1433, 1521, 2049,
    3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
];

/// Todas as opções de uma varredura, sem nada específico de CLI (`clap`) ou de HTTP: tanto
/// `main.rs` quanto `gui.rs` constroem um destes a partir da entrada que receberem.
pub struct ScanOptions {
    pub target: String,
    pub ports: Option<String>,
    pub udp_ports: Option<String>,
    pub exclude_hosts: Option<String>,
    pub exclude_ports: Option<String>,
    pub discover: bool,
    pub discover_method: DiscoverKind,
    pub max_hosts: u32,
    pub syn: bool,
    pub rules_file: Option<String>,
    pub concurrency: u16,
    pub max_rate: u32,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    pub retries: u32,
    pub no_tls: bool,
    pub no_os: bool,
    pub online: bool,
    pub nvd_url: String,
    /// Consulta o Shodan sobre cada host com alguma porta identificada (requer
    /// `SHODAN_API_KEY` no ambiente).
    pub shodan: bool,
    /// Consulta a reputação de cada host no VirusTotal (requer `VIRUSTOTAL_API_KEY`).
    pub virustotal: bool,
    /// Busca módulos do Metasploit para cada serviço identificado (requer `METASPLOIT_URL`,
    /// `METASPLOIT_USER`, `METASPLOIT_PASS`). Experimental — veja `src/msf.rs`.
    pub metasploit: bool,
    /// Dispara uma varredura ativa do Burp contra cada porta HTTP/HTTPS encontrada (requer
    /// `BURP_URL`, `BURP_API_KEY`). Experimental — veja `src/burp.rs`.
    pub burp: bool,
    /// Dispara uma varredura ativa do OWASP ZAP contra cada porta HTTP/HTTPS encontrada
    /// (requer `ZAP_URL`, `ZAP_API_KEY`). Validado ao vivo — veja `src/zap.rs` e `lab/`.
    pub zap: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            target: String::new(),
            ports: None,
            udp_ports: None,
            exclude_hosts: None,
            exclude_ports: None,
            discover: false,
            discover_method: DiscoverKind::Ping,
            max_hosts: 65536,
            syn: false,
            rules_file: None,
            concurrency: 200,
            max_rate: 0,
            connect_timeout_ms: 800,
            read_timeout_ms: 1500,
            retries: 1,
            no_tls: false,
            no_os: false,
            online: false,
            nvd_url: vulndb::NVD_URL.to_string(),
            shodan: false,
            virustotal: false,
            metasploit: false,
            burp: false,
            zap: false,
        }
    }
}

/// Mesmas opções de `ScanOptions`, mas todas opcionais: formato aceito tanto por
/// `POST /api/scan` na GUI quanto por um arquivo `--config` na CLI, onde campos ausentes
/// caem no padrão de `ScanOptions::default()`.
#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub struct PartialScanOptions {
    pub target: Option<String>,
    pub ports: Option<String>,
    pub udp_ports: Option<String>,
    pub exclude_hosts: Option<String>,
    pub exclude_ports: Option<String>,
    pub discover: bool,
    pub discover_method: Option<DiscoverKind>,
    pub max_hosts: Option<u32>,
    pub syn: bool,
    pub rules_file: Option<String>,
    pub concurrency: Option<u16>,
    pub max_rate: Option<u32>,
    pub connect_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub retries: Option<u32>,
    pub no_tls: bool,
    pub no_os: bool,
    pub online: bool,
    pub nvd_url: Option<String>,
    pub shodan: bool,
    pub virustotal: bool,
    pub metasploit: bool,
    pub burp: bool,
    pub zap: bool,
}

impl PartialScanOptions {
    /// Monta um `ScanOptions` completo, usando `target_fallback` quando o próprio
    /// `PartialScanOptions` não trouxer um alvo (ex.: a CLI ainda aceita o alvo como
    /// argumento posicional mesmo usando `--config` para o resto).
    pub fn into_options(self, target_fallback: Option<String>) -> Result<ScanOptions, String> {
        let defaults = ScanOptions::default();
        let target = self
            .target
            .or(target_fallback)
            .ok_or("informe um alvo, ou use --gui para a interface web")?;
        Ok(ScanOptions {
            target,
            ports: self.ports,
            udp_ports: self.udp_ports,
            exclude_hosts: self.exclude_hosts,
            exclude_ports: self.exclude_ports,
            discover: self.discover,
            discover_method: self.discover_method.unwrap_or(defaults.discover_method),
            max_hosts: self.max_hosts.unwrap_or(defaults.max_hosts),
            syn: self.syn,
            rules_file: self.rules_file,
            concurrency: self.concurrency.unwrap_or(defaults.concurrency),
            max_rate: self.max_rate.unwrap_or(defaults.max_rate),
            connect_timeout_ms: self
                .connect_timeout_ms
                .unwrap_or(defaults.connect_timeout_ms),
            read_timeout_ms: self.read_timeout_ms.unwrap_or(defaults.read_timeout_ms),
            retries: self.retries.unwrap_or(defaults.retries),
            no_tls: self.no_tls,
            no_os: self.no_os,
            online: self.online,
            nvd_url: self.nvd_url.unwrap_or(defaults.nvd_url),
            shodan: self.shodan,
            virustotal: self.virustotal,
            metasploit: self.metasploit,
            burp: self.burp,
            zap: self.zap,
        })
    }
}

/// Interpreta "22,80,1000-1010". Qualquer trecho inválido é erro: ignorá-lo deixaria
/// portas de fora sem que o relatório mostrasse.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        // Uma porta única é tratada como um intervalo de um elemento.
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        match (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
            (Ok(start), Ok(end)) if start >= 1 && start <= end => {
                ports.extend((start..=end).filter(|p| seen.insert(*p)));
            }
            _ => {
                return Err(format!(
                    "porta ou intervalo inválido: '{part}' (use 1 a 65535)"
                ))
            }
        }
    }
    Ok(ports)
}

/// Roda a varredura completa. `on_progress` recebe mensagens de andamento (a CLI as manda
/// para stderr; a GUI pode simplesmente ignorá-las ou guardá-las para mostrar depois).
pub async fn execute(opts: ScanOptions, on_progress: impl Fn(&str)) -> Result<Report, String> {
    let mut tcp_ports = match &opts.ports {
        Some(spec) => parse_ports(spec)?,
        None => TOP_PORTS.to_vec(),
    };
    let mut udp_ports = parse_ports(opts.udp_ports.as_deref().unwrap_or(""))?;
    if let Some(spec) = &opts.exclude_ports {
        let excluded: HashSet<u16> = parse_ports(spec)?.into_iter().collect();
        tcp_ports.retain(|p| !excluded.contains(p));
        udp_ports.retain(|p| !excluded.contains(p));
    }
    if tcp_ports.is_empty() && udp_ports.is_empty() {
        return Err(
            "nenhuma porta informada (ou todas foram removidas por --exclude-ports)".into(),
        );
    }

    let mut warnings = Vec::new();
    let exclude = match &opts.exclude_hosts {
        Some(spec) => {
            let (set, notes) = targets::resolve_exclusions(spec, opts.max_hosts as usize);
            warnings.extend(notes);
            set
        }
        None => HashSet::new(),
    };
    let (mut hosts, target_warnings) =
        targets::resolve_targets(&opts.target, opts.max_hosts as usize, &exclude)?;
    warnings.extend(target_warnings);
    if hosts.is_empty() {
        return Err(format!(
            "nenhum alvo válido em '{}' {}",
            opts.target,
            warnings.join("; ")
        ));
    }

    let custom_rules = match &opts.rules_file {
        Some(path) => fingerprints::load_custom_rules(path)?,
        None => Vec::new(),
    };

    let syn_scanner = if opts.syn {
        Some(SynScanner::new().map_err(|e| format!("--syn precisa de root/CAP_NET_RAW: {e}"))?)
    } else {
        None
    };
    if opts.syn && !opts.no_tls {
        warnings.push("--syn não faz conexão de verdade: TLS, banner e versão de serviço ficam desativados nesta varredura".into());
    }

    let cfg = ScanConfig {
        tcp_ports,
        udp_ports,
        concurrency: usize::from(opts.concurrency),
        connect_timeout: Duration::from_millis(opts.connect_timeout_ms),
        read_timeout: Duration::from_millis(opts.read_timeout_ms),
        retries: opts.retries,
        tls: !opts.no_tls,
        pacer: Pacer::new(opts.max_rate),
        custom_rules,
        syn_scanner,
    };

    if opts.discover {
        on_progress(&format!(
            "Procurando hosts ativos entre {} (método: {:?})...",
            hosts.len(),
            opts.discover_method
        ));
        let (alive, notes) = match opts.discover_method {
            DiscoverKind::Ping => scanner::discover(hosts, &cfg).await,
            DiscoverKind::Arp => scanner::discover_arp(hosts, &cfg).await,
        };
        hosts = alive;
        warnings.extend(notes);
    }
    on_progress(&format!(
        "Varrendo {} host(s), {} porta(s) TCP e {} UDP...",
        hosts.len(),
        cfg.tcp_ports.len(),
        cfg.udp_ports.len()
    ));
    let mut report = scanner::scan(&hosts, &cfg).await;
    report.warnings.splice(0..0, warnings);

    if !opts.no_os {
        scanner::fill_os_guess(&mut report, cfg.connect_timeout).await;
    }
    if opts.online {
        on_progress("Consultando o NVD (respostas ficam em cache por 24h)...");
        let nvd = vulndb::Nvd::new(opts.nvd_url.clone())?;
        scanner::fill_online(&mut report, &nvd).await;
        nvd.persist();
    }

    if opts.shodan || opts.virustotal {
        on_progress("Consultando Shodan/VirusTotal sobre os hosts encontrados...");
        fill_host_intel(&mut report, opts.shodan, opts.virustotal).await?;
    }

    if opts.metasploit {
        on_progress(
            "Buscando módulos do Metasploit para os serviços encontrados (experimental)...",
        );
        fill_metasploit(&mut report).await;
    }
    if opts.burp {
        on_progress("Disparando varreduras do Burp contra os serviços HTTP(S) encontrados (experimental)...");
        fill_burp(&mut report).await;
    }
    if opts.zap {
        on_progress("Disparando varreduras do OWASP ZAP contra os serviços HTTP(S) encontrados...");
        fill_zap(&mut report).await;
    }

    Ok(report)
}

/// `None` se a porta não falou HTTP/HTTPS; senão o esquema a usar na URL. Olha o banner (e
/// não `r.service`) de propósito: quando o produto é identificado, `r.service` vira algo
/// como "nginx 1.19.10" ou "Apache httpd 2.4.25" — nunca começa com "HTTP"/"HTTPS", mesmo
/// sendo claramente HTTP (bug encontrado ao testar --zap ao vivo contra o laboratório: nunca
/// disparava para nenhum servidor web cujo produto o Víbora já tivesse reconhecido).
fn http_scheme(r: &PortResult) -> Option<&'static str> {
    if !r.banner.as_deref().is_some_and(|b| b.starts_with("HTTP/")) {
        return None;
    }
    Some(if r.tls.is_some() { "https" } else { "http" })
}

/// Lê `METASPLOIT_URL`/`METASPLOIT_USER`/`METASPLOIT_PASS` (e opcionalmente
/// `METASPLOIT_INSECURE_TLS=1` para aceitar o certificado autoassinado que o `msfrpcd` usa
/// por padrão) e busca módulos para cada serviço identificado. Veja o aviso de confiança em
/// `src/msf.rs`: não foi validado contra uma instância real.
fn metasploit_client() -> Result<crate::msf::MsfClient, String> {
    let url =
        std::env::var("METASPLOIT_URL").map_err(|_| "METASPLOIT_URL não definida".to_string())?;
    let user =
        std::env::var("METASPLOIT_USER").map_err(|_| "METASPLOIT_USER não definida".to_string())?;
    let pass =
        std::env::var("METASPLOIT_PASS").map_err(|_| "METASPLOIT_PASS não definida".to_string())?;
    let insecure = std::env::var("METASPLOIT_INSECURE_TLS")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    crate::msf::MsfClient::new(url, user, pass, insecure)
}

fn has_identified_product(service: &str) -> bool {
    service != "desconhecido" && !service.ends_with("(presumido pela porta)")
}

/// Nunca aborta a varredura inteira: uma configuração ausente/errada só marca o erro em
/// cada porta, do mesmo jeito que `fill_host_intel` faz para Shodan/VirusTotal. Só marca o
/// erro nas portas que a busca realmente tentaria (produto identificado): sem essa
/// filtragem, um `--metasploit` sem `METASPLOIT_URL` definida espalhava o erro até em
/// portas SSH/FTP que a busca nunca teria tocado, poluindo o relatório.
async fn fill_metasploit(report: &mut Report) {
    let client = match metasploit_client() {
        Ok(c) => c,
        Err(e) => {
            for r in report.ports.iter_mut() {
                if has_identified_product(&r.service) {
                    r.msf_error = Some(e.clone());
                }
            }
            return;
        }
    };

    for r in report.ports.iter_mut() {
        if !has_identified_product(&r.service) {
            continue; // sem produto identificado, a busca só traria ruído
        }
        let query = r.service.split_whitespace().next().unwrap_or(&r.service);
        match client.search(query).await {
            Ok(mods) => r.msf_exploits = mods,
            Err(e) => r.msf_error = Some(e),
        }
    }
}

fn burp_client() -> Result<crate::burp::BurpClient, String> {
    let url = std::env::var("BURP_URL").map_err(|_| "BURP_URL não definida".to_string())?;
    let api_key =
        std::env::var("BURP_API_KEY").map_err(|_| "BURP_API_KEY não definida".to_string())?;
    crate::burp::BurpClient::new(url, api_key)
}

/// Dispara uma varredura ativa contra cada porta identificada como HTTP/HTTPS. Veja o
/// aviso de confiança em `src/burp.rs`. Nunca aborta a varredura inteira, e só marca o erro
/// nas portas HTTP/HTTPS (mesmo motivo de `fill_metasploit`: não poluir portas que a
/// varredura nunca tentaria tocar).
async fn fill_burp(report: &mut Report) {
    let client = match burp_client() {
        Ok(c) => c,
        Err(e) => {
            for r in report.ports.iter_mut() {
                if http_scheme(r).is_some() {
                    r.burp_error = Some(e.clone());
                }
            }
            return;
        }
    };

    for r in report.ports.iter_mut() {
        let Some(scheme) = http_scheme(r) else {
            continue;
        };
        let target_url = format!("{scheme}://{}:{}/", r.ip, r.port);
        match client.start_scan(&target_url).await {
            Ok(task_id) => r.burp_scan = Some(task_id),
            Err(e) => r.burp_error = Some(e),
        }
    }
}

fn zap_client() -> Result<crate::zap::ZapClient, String> {
    let url = std::env::var("ZAP_URL").map_err(|_| "ZAP_URL não definida".to_string())?;
    let api_key =
        std::env::var("ZAP_API_KEY").map_err(|_| "ZAP_API_KEY não definida".to_string())?;
    crate::zap::ZapClient::new(url, api_key)
}

/// Dispara uma varredura ativa do OWASP ZAP contra cada porta identificada como
/// HTTP/HTTPS. Veja `src/zap.rs`: validado ao vivo contra um ZAP real (`lab/`). Mesma
/// filtragem de erro de `fill_burp`: só marca `zap_error` nas portas HTTP/HTTPS.
async fn fill_zap(report: &mut Report) {
    let client = match zap_client() {
        Ok(c) => c,
        Err(e) => {
            for r in report.ports.iter_mut() {
                if http_scheme(r).is_some() {
                    r.zap_error = Some(e.clone());
                }
            }
            return;
        }
    };

    for r in report.ports.iter_mut() {
        let Some(scheme) = http_scheme(r) else {
            continue;
        };
        let target_url = format!("{scheme}://{}:{}/", r.ip, r.port);
        match client.start_scan(&target_url).await {
            Ok(status_url) => r.zap_scan = Some(status_url),
            Err(e) => r.zap_error = Some(e),
        }
    }
}

/// Enriquece o relatório com Shodan/VirusTotal para cada IP distinto que apareceu em
/// `report.ports` (hosts sem nenhuma porta registrada, nem fechada, não são consultados:
/// a varredura não tem nada a dizer sobre eles).
async fn fill_host_intel(
    report: &mut Report,
    want_shodan: bool,
    want_vt: bool,
) -> Result<(), String> {
    let mut ips: Vec<String> = report.ports.iter().map(|r| r.ip.to_string()).collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Ok(());
    }
    let client = intel::IntelClient::new()?;
    let mut host_intel = Vec::with_capacity(ips.len());
    for ip in ips {
        host_intel.push(client.lookup_host(&ip, want_shodan, want_vt).await);
    }
    report.host_intel = host_intel;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portas_validas() {
        assert_eq!(parse_ports(" 22 , 80-82,81 ").unwrap(), [22, 80, 81, 82]);
        assert_eq!(parse_ports("65534-65535").unwrap(), [65534, 65535]);
        assert!(parse_ports("").unwrap().is_empty());
    }

    #[test]
    fn portas_invalidas_sao_erro() {
        for spec in ["abc", "0", "65536", "10-5", "22,x", "1-2-3"] {
            assert!(parse_ports(spec).is_err(), "deveria rejeitar {spec}");
        }
    }
}
