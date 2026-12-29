// Enriquecimento opcional com fontes de inteligência de ameaça já existentes na internet:
// Shodan (o que já se sabe publicamente sobre o host) e VirusTotal (reputação do IP).
//
// As chaves de API vêm só do ambiente (SHODAN_API_KEY / VIRUSTOTAL_API_KEY), nunca de uma
// flag de linha de comando, pelo mesmo motivo do NVD_API_KEY em vulndb.rs: não ficar no
// histórico do shell nem em `ps`.
//
// Nota sobre o pedido original de integrar "Semgrep MCP", "CVE MCP", "Burp AI Agent",
// "Kali MCP" e "Metasploit MCP": esses são servidores MCP pensados para rodar dentro de uma
// sessão de assistente (Claude Code etc.), não bibliotecas para embutir num binário Rust.
// Dos sete pedidos, ficaram de fora deste módulo, com o motivo:
//   - CVE: já coberto por `vulndb.rs`/`--online` (consulta real ao NVD).
//   - Semgrep: é análise estática de código-fonte, não tem alvo de rede para aplicar aqui.
//   - Burp (REST API) e Metasploit (RPC): exigiriam uma instância rodando e acessível
//     (`msfrpcd`/Burp com a API ligada) para implementar e testar de verdade; nenhuma
//     estava disponível neste ambiente de desenvolvimento, e os hosts de Shodan/VirusTotal
//     também não estão liberados na rede deste sandbox — os clientes abaixo foram testados
//     só com respostas de exemplo (fixtures) nos testes unitários, nunca ao vivo.
//   - Kali: não é uma API, é um conjunto de ferramentas de linha de comando (nmap, nikto,
//     ...); chamar essas ferramentas externas duplicaria o que o próprio Víbora já faz.

use std::time::Duration;

use serde::{Deserialize, Serialize};

fn short_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "tempo esgotado".to_string()
    } else if e.is_connect() {
        "falha de conexão".to_string()
    } else {
        e.to_string()
    }
}

/// O que o Shodan já tem indexado sobre o host, independente da nossa própria varredura.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct ShodanInfo {
    pub org: Option<String>,
    pub os: Option<String>,
    pub ports: Vec<u16>,
    pub hostnames: Vec<String>,
    /// CVEs que o próprio Shodan já associa ao host (ex.: por versão de serviço indexada).
    pub vulns: Vec<String>,
}

/// Reputação do IP no VirusTotal: quantos motores de análise o marcam.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct VtInfo {
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub reputation: i64,
}

/// Resultado do enriquecimento de um host: cada fonte tem seu dado OU seu erro, nunca os
/// dois — uma falha numa fonte não deve esconder o sucesso da outra.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct HostIntel {
    pub ip: String,
    pub shodan: Option<ShodanInfo>,
    pub shodan_error: Option<String>,
    pub virustotal: Option<VtInfo>,
    pub virustotal_error: Option<String>,
}

pub struct IntelClient {
    client: reqwest::Client,
    shodan_key: Option<String>,
    vt_key: Option<String>,
}

impl IntelClient {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| short_error(&e))?;
        Ok(IntelClient {
            client,
            shodan_key: std::env::var("SHODAN_API_KEY").ok(),
            vt_key: std::env::var("VIRUSTOTAL_API_KEY").ok(),
        })
    }

    /// Busca Shodan e/ou VirusTotal para um IP, conforme pedido, e junta num só resultado.
    /// Nunca falha: cada fonte ausente ou com erro só deixa seu campo `None`/com a mensagem.
    pub async fn lookup_host(&self, ip: &str, want_shodan: bool, want_vt: bool) -> HostIntel {
        let mut intel = HostIntel {
            ip: ip.to_string(),
            ..Default::default()
        };

        if want_shodan {
            match &self.shodan_key {
                None => intel.shodan_error = Some("SHODAN_API_KEY não definida".to_string()),
                Some(key) => match self.shodan(ip, key).await {
                    Ok(info) => intel.shodan = Some(info),
                    Err(e) => intel.shodan_error = Some(e),
                },
            }
        }

        if want_vt {
            match &self.vt_key {
                None => {
                    intel.virustotal_error = Some("VIRUSTOTAL_API_KEY não definida".to_string())
                }
                Some(key) => match self.virustotal(ip, key).await {
                    Ok(info) => intel.virustotal = Some(info),
                    Err(e) => intel.virustotal_error = Some(e),
                },
            }
        }

        intel
    }

    async fn shodan(&self, ip: &str, key: &str) -> Result<ShodanInfo, String> {
        let url = format!("https://api.shodan.io/shodan/host/{ip}");
        let response = self
            .client
            .get(&url)
            .query(&[("key", key)])
            .send()
            .await
            .map_err(|e| format!("falha ao acessar o Shodan: {}", short_error(&e)))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(ShodanInfo::default()); // sem registro no Shodan não é erro
        }
        if !response.status().is_success() {
            return Err(format!("Shodan respondeu {}", response.status()));
        }
        parse_shodan(&response.text().await.map_err(|e| short_error(&e))?)
    }

    async fn virustotal(&self, ip: &str, key: &str) -> Result<VtInfo, String> {
        let url = format!("https://www.virustotal.com/api/v3/ip_addresses/{ip}");
        let response = self
            .client
            .get(&url)
            .header("x-apikey", key)
            .send()
            .await
            .map_err(|e| format!("falha ao acessar o VirusTotal: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("VirusTotal respondeu {}", response.status()));
        }
        parse_virustotal(&response.text().await.map_err(|e| short_error(&e))?)
    }
}

fn parse_shodan(body: &str) -> Result<ShodanInfo, String> {
    #[derive(Deserialize)]
    struct RawShodanHost {
        org: Option<String>,
        os: Option<String>,
        #[serde(default)]
        ports: Vec<u16>,
        #[serde(default)]
        hostnames: Vec<String>,
        #[serde(default)]
        vulns: Vec<String>,
    }
    let raw: RawShodanHost =
        serde_json::from_str(body).map_err(|e| format!("resposta inesperada do Shodan: {e}"))?;
    Ok(ShodanInfo {
        org: raw.org,
        os: raw.os,
        ports: raw.ports,
        hostnames: raw.hostnames,
        vulns: raw.vulns,
    })
}

fn parse_virustotal(body: &str) -> Result<VtInfo, String> {
    #[derive(Deserialize)]
    struct Root {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        attributes: Attributes,
    }
    #[derive(Deserialize)]
    struct Attributes {
        last_analysis_stats: Stats,
        #[serde(default)]
        reputation: i64,
    }
    #[derive(Deserialize)]
    struct Stats {
        #[serde(default)]
        malicious: u32,
        #[serde(default)]
        suspicious: u32,
        #[serde(default)]
        harmless: u32,
    }
    let root: Root = serde_json::from_str(body)
        .map_err(|e| format!("resposta inesperada do VirusTotal: {e}"))?;
    Ok(VtInfo {
        malicious: root.data.attributes.last_analysis_stats.malicious,
        suspicious: root.data.attributes.last_analysis_stats.suspicious,
        harmless: root.data.attributes.last_analysis_stats.harmless,
        reputation: root.data.attributes.reputation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreta_resposta_do_shodan() {
        let body = r#"{
            "org": "Exemplo LTDA",
            "os": "Linux",
            "ports": [22, 80, 443],
            "hostnames": ["host.exemplo.com"],
            "vulns": ["CVE-2021-1234"]
        }"#;
        let info = parse_shodan(body).unwrap();
        assert_eq!(info.org.as_deref(), Some("Exemplo LTDA"));
        assert_eq!(info.ports, vec![22, 80, 443]);
        assert_eq!(info.vulns, vec!["CVE-2021-1234"]);
    }

    #[test]
    fn shodan_sem_campos_opcionais_nao_falha() {
        let info = parse_shodan("{}").unwrap();
        assert_eq!(info, ShodanInfo::default());
    }

    #[test]
    fn interpreta_resposta_do_virustotal() {
        let body = r#"{
            "data": {
                "attributes": {
                    "reputation": -12,
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 1,
                        "harmless": 70,
                        "undetected": 10,
                        "timeout": 0
                    }
                }
            }
        }"#;
        let info = parse_virustotal(body).unwrap();
        assert_eq!(info.malicious, 3);
        assert_eq!(info.suspicious, 1);
        assert_eq!(info.harmless, 70);
        assert_eq!(info.reputation, -12);
    }

    #[test]
    fn virustotal_resposta_invalida_e_erro() {
        assert!(parse_virustotal("{\"oops\": true}").is_err());
    }
}
