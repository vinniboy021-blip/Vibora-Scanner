// Motor de varredura compartilhado entre a CLI (main.rs) e a interface web (gui.rs): resolve
// alvos/portas, monta a configuração e roda o scan, devolvendo o `Report` pronto para qualquer
// um dos dois renderizar do seu jeito (texto/HTML no terminal, JSON na API da GUI).

use std::collections::HashSet;
use std::time::Duration;

use crate::scanner::{self, DiscoverKind, Pacer, Report, ScanConfig};
use crate::synscan::SynScanner;
use crate::{fingerprints, targets, vulndb};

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
        }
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
            _ => return Err(format!("porta ou intervalo inválido: '{part}' (use 1 a 65535)")),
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
        return Err("nenhuma porta informada (ou todas foram removidas por --exclude-ports)".into());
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
    let (mut hosts, target_warnings) = targets::resolve_targets(&opts.target, opts.max_hosts as usize, &exclude)?;
    warnings.extend(target_warnings);
    if hosts.is_empty() {
        return Err(format!("nenhum alvo válido em '{}' {}", opts.target, warnings.join("; ")));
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
        on_progress(&format!("Procurando hosts ativos entre {} (método: {:?})...", hosts.len(), opts.discover_method));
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

    Ok(report)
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
