// Interpreta a especificação de alvos: IP, hostname, CIDR, lista separada por vírgula
// ou "@arquivo" com um alvo por linha.

use std::collections::HashSet;
use std::net::{IpAddr, ToSocketAddrs};

use ipnet::IpNet;

/// Um alvo. O hostname original é preservado porque servidores web e TLS com vários
/// sites no mesmo IP só respondem corretamente se souberem o nome (Host/SNI).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub ip: IpAddr,
    pub hostname: Option<String>,
}

/// Expande uma entrada em alvos, lendo no máximo `limit` endereços.
fn expand_entry(entry: &str, limit: usize) -> Result<Vec<Target>, String> {
    if entry.contains('/') {
        let net: IpNet = entry
            .parse()
            .map_err(|_| format!("CIDR inválido: '{entry}'"))?;
        // take() é essencial: um /64 IPv6 tem 2^64 endereços e esgotaria a memória.
        return Ok(net
            .hosts()
            .take(limit)
            .map(|ip| Target { ip, hostname: None })
            .collect());
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Ok(vec![Target { ip, hostname: None }]);
    }
    let addrs: Vec<IpAddr> = (entry, 0)
        .to_socket_addrs()
        .map_err(|e| format!("não foi possível resolver '{entry}': {e}"))?
        .map(|a| a.ip())
        .collect();
    // Prefere IPv4 quando o nome tem os dois, por ser o caso mais comum em laboratório.
    let ip = addrs
        .iter()
        .find(|ip| ip.is_ipv4())
        .or(addrs.first())
        .ok_or_else(|| format!("'{entry}' não tem endereço IP"))?;
    Ok(vec![Target {
        ip: *ip,
        hostname: Some(entry.to_string()),
    }])
}

/// Expande uma especificação (mesma sintaxe de alvos) só para obter um conjunto de IPs
/// a excluir; usado por --exclude-hosts. Entradas inválidas viram aviso, não erro, para
/// não travar a varredura por causa de uma exclusão mal escrita.
pub fn resolve_exclusions(spec: &str, max_hosts: usize) -> (HashSet<IpAddr>, Vec<String>) {
    let mut excluded = HashSet::new();
    let mut warnings = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        match expand_entry(entry, max_hosts + 1) {
            Ok(list) => excluded.extend(list.into_iter().map(|t| t.ip)),
            Err(e) => warnings.push(format!("exclusão ignorada: {e}")),
        }
    }
    (excluded, warnings)
}

/// Resolve a especificação completa. Devolve os alvos (sem repetição, na ordem dada) e
/// os avisos das entradas ignoradas ou excluídas. Erra se o total passar de `max_hosts`:
/// cortar em silêncio faria o relatório parecer completo sem ser.
pub fn resolve_targets(
    spec: &str,
    max_hosts: usize,
    exclude: &HashSet<IpAddr>,
) -> Result<(Vec<Target>, Vec<String>), String> {
    let content = match spec.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("não foi possível ler '{path}': {e}"))?,
        None => spec.to_string(),
    };

    let mut targets = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let mut excluded_count = 0usize;
    let entries = content
        .lines()
        .map(|line| line.split('#').next().unwrap_or("")) // descarta comentários
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty());

    for entry in entries {
        match expand_entry(entry, max_hosts + 1) {
            Ok(list) => {
                for target in list {
                    if exclude.contains(&target.ip) {
                        excluded_count += 1;
                    } else if seen.insert(target.clone()) {
                        targets.push(target);
                    }
                }
            }
            Err(e) => warnings.push(e),
        }
        if targets.len() > max_hosts {
            return Err(format!(
                "mais de {max_hosts} hosts; reduza a faixa ou aumente --max-hosts"
            ));
        }
    }
    if excluded_count > 0 {
        warnings.push(format!(
            "{excluded_count} alvo(s) removido(s) por --exclude-hosts"
        ));
    }
    Ok((targets, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Atalho: resolve e devolve só os IPs como texto.
    fn ips(spec: &str) -> Vec<String> {
        resolve_targets(spec, 1000, &HashSet::new())
            .unwrap()
            .0
            .iter()
            .map(|t| t.ip.to_string())
            .collect()
    }

    #[test]
    fn ip_cidr_e_lista_sem_duplicatas() {
        assert_eq!(ips("192.168.1.1"), ["192.168.1.1"]);
        assert_eq!(ips("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(ips("10.0.0.5/32"), ["10.0.0.5"]);
        assert_eq!(ips("10.0.0.1, 10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"]);
    }

    #[test]
    fn faixa_gigante_gera_erro_em_vez_de_travar() {
        assert!(resolve_targets("2001:db8::/64", 1000, &HashSet::new()).is_err());
        assert!(resolve_targets("10.0.0.0/8", 1000, &HashSet::new()).is_err());
    }

    #[test]
    fn entrada_invalida_vira_aviso() {
        let (targets, warnings) =
            resolve_targets("10.0.0.1,10.0.0.0/99", 1000, &HashSet::new()).unwrap();
        assert_eq!((targets.len(), warnings.len()), (1, 1));
    }

    #[test]
    fn exclude_hosts_remove_do_resultado() {
        let (excluded, warnings) = resolve_exclusions("10.0.0.2", 1000);
        assert!(warnings.is_empty());
        let (targets, notes) = resolve_targets("10.0.0.0/30", 1000, &excluded).unwrap();
        assert_eq!(
            targets.iter().map(|t| t.ip.to_string()).collect::<Vec<_>>(),
            ["10.0.0.1"]
        );
        assert!(notes.iter().any(|n| n.contains("1 alvo(s) removido")));
    }
}
