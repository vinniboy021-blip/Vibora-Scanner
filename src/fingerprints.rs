// Base de conhecimento local: como reconhecer um produto pelo banner e quais CVEs
// afetam cada FAIXA de versões. Comparar versões (em vez de usar uma regex por CVE)
// evita acusar versões já corrigidas, como nginx 1.17 para um bug corrigido na 1.13.3.

use std::cmp::Ordering;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Um achado: CVEs, gravidade, explicação e em que evidência ele se apoia.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Finding {
    pub cves: Vec<String>,
    pub severity: &'static str,
    pub note: String,
    /// "versão anunciada": inferido do banner, pode ser falso positivo quando a distro
    /// aplica a correção sem mudar a versão. "observado": comportamento visto no alvo.
    pub basis: &'static str,
}

impl Finding {
    /// Cria um achado baseado em comportamento observado diretamente no alvo.
    pub fn observed(severity: &'static str, note: &str) -> Self {
        Finding {
            cves: Vec::new(),
            severity,
            note: note.to_string(),
            basis: "observado",
        }
    }
}

/// Produto reconhecível. O primeiro grupo de captura de `pattern` é a versão.
struct Product {
    name: &'static str,
    /// Par "fornecedor:produto" do CPE, usado na consulta ao NVD.
    cpe: &'static str,
    pattern: &'static str,
}

const PRODUCTS: &[Product] = &[
    Product {
        name: "OpenSSH",
        cpe: "openbsd:openssh",
        pattern: r"OpenSSH_(\d+\.\d+)",
    },
    Product {
        name: "vsftpd",
        cpe: "vsftpd_project:vsftpd",
        pattern: r"(?i)vsftpd (\d+\.\d+\.\d+)",
    },
    // A letra final faz parte da versão no ProFTPD (1.3.3b é anterior a 1.3.3c).
    Product {
        name: "ProFTPD",
        cpe: "proftpd:proftpd",
        pattern: r"ProFTPD (\d+\.\d+\.\d+(?:[a-z]\b)?)",
    },
    Product {
        name: "Apache httpd",
        cpe: "apache:http_server",
        pattern: r"Apache/(\d+\.\d+\.\d+)",
    },
    Product {
        name: "nginx",
        cpe: "f5:nginx",
        pattern: r"nginx/(\d+\.\d+\.\d+)",
    },
    Product {
        name: "IIS",
        cpe: "microsoft:internet_information_services",
        pattern: r"Microsoft-IIS/(\d+\.\d+)",
    },
    Product {
        name: "Exim",
        cpe: "exim:exim",
        pattern: r"Exim (\d+\.\d+)",
    },
    // Os três abaixo casam com o banner montado em probes.rs a partir do protocolo binário/INFO.
    Product {
        name: "MySQL",
        cpe: "oracle:mysql",
        pattern: r"^MySQL (\d+\.\d+\.\d+)",
    },
    Product {
        name: "MariaDB",
        cpe: "mariadb:mariadb",
        pattern: r"^MariaDB (\d+\.\d+\.\d+)",
    },
    Product {
        name: "Redis",
        cpe: "redis:redis",
        pattern: r"^redis_version:(\d+\.\d+\.\d+)",
    },
];

/// CVE que afeta `product` quando min <= versão < fixed.
struct VulnRule {
    product: &'static str,
    min: &'static str,
    fixed: &'static str,
    cve: &'static str,
    severity: &'static str,
    note: &'static str,
}

/// Construtor curto, só para manter a tabela abaixo legível.
const fn rule(
    product: &'static str,
    min: &'static str,
    fixed: &'static str,
    cve: &'static str,
    severity: &'static str,
    note: &'static str,
) -> VulnRule {
    VulnRule {
        product,
        min,
        fixed,
        cve,
        severity,
        note,
    }
}

// Base reduzida e escrita à mão: ausência de achado NÃO significa ausência de falha.
const RULES: &[VulnRule] = &[
    rule(
        "OpenSSH",
        "0",
        "7.8",
        "CVE-2018-15473",
        "Média",
        "Enumeração de usuários válidos.",
    ),
    rule(
        "OpenSSH",
        "8.5",
        "9.8",
        "CVE-2024-6387",
        "Alta",
        "regreSSHion: condição de corrida com possível RCE em Linux/glibc.",
    ),
    rule(
        "vsftpd",
        "2.3.4",
        "2.3.5",
        "CVE-2011-2523",
        "Crítica",
        "Backdoor no pacote distribuído em 2011 (nem toda cópia da 2.3.4 o contém).",
    ),
    rule(
        "ProFTPD",
        "1.3.2",
        "1.3.3c",
        "CVE-2010-4221",
        "Crítica",
        "Estouro de pilha no tratamento de Telnet IAC, com RCE.",
    ),
    rule(
        "ProFTPD",
        "1.3.5",
        "1.3.5a",
        "CVE-2015-3306",
        "Crítica",
        "mod_copy permite copiar arquivos sem autenticação (se o módulo estiver ativo).",
    ),
    rule(
        "Apache httpd",
        "1.3.0",
        "2.0.65",
        "CVE-2011-3192",
        "Alta",
        "Negação de serviço via cabeçalho Range.",
    ),
    rule(
        "Apache httpd",
        "2.2.0",
        "2.2.20",
        "CVE-2011-3192",
        "Alta",
        "Negação de serviço via cabeçalho Range.",
    ),
    rule(
        "Apache httpd",
        "2.2.0",
        "2.2.22",
        "CVE-2012-0053",
        "Média",
        "Página de erro 400 expõe cookies HttpOnly.",
    ),
    rule(
        "Apache httpd",
        "2.4.0",
        "2.4.49",
        "CVE-2021-40438",
        "Crítica",
        "SSRF via mod_proxy (se o módulo estiver ativo).",
    ),
    rule(
        "Apache httpd",
        "2.4.49",
        "2.4.50",
        "CVE-2021-41773",
        "Alta",
        "Path traversal; vira RCE com mod_cgi e acesso liberado.",
    ),
    rule(
        "Apache httpd",
        "2.4.49",
        "2.4.51",
        "CVE-2021-42013",
        "Crítica",
        "Path traversal/RCE; correção incompleta do CVE-2021-41773.",
    ),
    rule(
        "nginx",
        "0.5.6",
        "1.12.1",
        "CVE-2017-7529",
        "Alta",
        "Integer overflow no filtro Range expõe memória do cache.",
    ),
    rule(
        "nginx",
        "1.13.0",
        "1.13.3",
        "CVE-2017-7529",
        "Alta",
        "Integer overflow no filtro Range expõe memória do cache.",
    ),
    rule(
        "nginx",
        "0.6.18",
        "1.20.1",
        "CVE-2021-23017",
        "Alta",
        "Escrita fora dos limites no resolver DNS (se 'resolver' estiver em uso).",
    ),
    rule(
        "IIS",
        "6.0",
        "6.1",
        "CVE-2017-7269",
        "Crítica",
        "Estouro de buffer no WebDAV, com RCE (se WebDAV estiver ativo).",
    ),
    rule(
        "Exim",
        "4.87",
        "4.92",
        "CVE-2019-10149",
        "Crítica",
        "Execução de comandos via endereço de destinatário.",
    ),
    rule(
        "MySQL",
        "5.1.0",
        "5.1.63",
        "CVE-2012-2122",
        "Média",
        "Bypass de autenticação por tentativas repetidas (só em alguns builds).",
    ),
    rule(
        "MySQL",
        "5.5.0",
        "5.5.24",
        "CVE-2012-2122",
        "Média",
        "Bypass de autenticação por tentativas repetidas (só em alguns builds).",
    ),
    rule(
        "MySQL",
        "5.6.0",
        "5.6.6",
        "CVE-2012-2122",
        "Média",
        "Bypass de autenticação por tentativas repetidas (só em alguns builds).",
    ),
    rule(
        "Redis",
        "0",
        "6.2.20",
        "CVE-2025-49844",
        "Crítica",
        "RediShell: use-after-free em Lua, com RCE para quem executa scripts.",
    ),
    rule(
        "Redis",
        "7.0.0",
        "7.2.11",
        "CVE-2025-49844",
        "Crítica",
        "RediShell: use-after-free em Lua, com RCE para quem executa scripts.",
    ),
    rule(
        "Redis",
        "7.4.0",
        "7.4.6",
        "CVE-2025-49844",
        "Crítica",
        "RediShell: use-after-free em Lua, com RCE para quem executa scripts.",
    ),
    rule(
        "Redis",
        "8.0.0",
        "8.0.4",
        "CVE-2025-49844",
        "Crítica",
        "RediShell: use-after-free em Lua, com RCE para quem executa scripts.",
    ),
    rule(
        "Redis",
        "8.2.0",
        "8.2.2",
        "CVE-2025-49844",
        "Crítica",
        "RediShell: use-after-free em Lua, com RCE para quem executa scripts.",
    ),
];

/// Converte "1.3.3c" em [1, 3, 3, 3]: cada número vira um componente e a letra
/// final vira mais um (a=1, b=2, c=3), o que preserva a ordem entre as versões.
fn version_key(version: &str) -> Vec<u32> {
    let digits = version.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let mut key: Vec<u32> = digits.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    if let Some(letter) = version[digits.len()..].bytes().next() {
        key.push(u32::from(letter - b'a') + 1);
    }
    key
}

/// Compara versões numericamente (1.9 < 1.12), completando com zeros a mais curta.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (version_key(a), version_key(b));
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a.cmp(&b)
}

/// Produto e versão extraídos de um banner.
#[derive(Clone, Debug, PartialEq)]
pub struct Identified {
    pub name: &'static str,
    pub version: String,
    pub cpe: String,
}

/// Regex compiladas uma única vez e compartilhadas por todas as tarefas.
fn compiled_products() -> &'static [(Regex, &'static Product)] {
    static COMPILED: OnceLock<Vec<(Regex, &'static Product)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        PRODUCTS
            .iter()
            .map(|p| (Regex::new(p.pattern).expect("regex de produto inválida"), p))
            .collect()
    })
}

/// Tenta reconhecer produto e versão em um banner.
pub fn identify(banner: &str) -> Option<Identified> {
    compiled_products().iter().find_map(|(regex, product)| {
        let version = regex.captures(banner)?.get(1)?.as_str().to_string();
        Some(Identified {
            name: product.name,
            cpe: format!("cpe:2.3:a:{}:{}", product.cpe, version),
            version,
        })
    })
}

/// Uma regra equivalente a VulnRule, mas com campos próprios (String), para poder vir
/// de um arquivo externo (--rules-file) carregado em tempo de execução.
#[derive(Deserialize, Clone)]
pub struct CustomRule {
    pub product: String,
    pub min: String,
    pub fixed: String,
    pub cve: String,
    pub severity: String,
    pub note: String,
}

/// Lê um arquivo JSON com uma lista de CustomRule (mesmos campos de VulnRule, como texto),
/// para complementar a base embutida sem precisar recompilar.
///
/// Formato esperado: `[{"product":"Apache httpd","min":"2.4.0","fixed":"2.4.52",
/// "cve":"CVE-xxxx-yyyy","severity":"Alta","note":"..."}, ...]`
/// O campo `product` deve bater com o nome usado em PRODUCTS (ex.: "Apache httpd", "nginx",
/// "OpenSSH", "MySQL", "MariaDB", "Redis", "vsftpd", "ProFTPD", "IIS", "Exim").
pub fn load_custom_rules(path: &str) -> Result<Vec<CustomRule>, String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("não foi possível ler '{path}': {e}"))?;
    serde_json::from_str(&content)
        .map_err(|e| format!("'{path}' não é uma lista de regras válida: {e}"))
}

/// A gravidade de uma CustomRule é texto livre; valida contra os quatro níveis conhecidos
/// para não deixar passar algo que report.rs não saiba colorir/ordenar.
fn validated_severity(severity: &str) -> &'static str {
    match severity {
        "Crítica" => "Crítica",
        "Alta" => "Alta",
        "Média" => "Média",
        _ => "Baixa",
    }
}

/// Lista os CVEs que afetam a versão identificada: da base embutida mais as regras
/// externas fornecidas via --rules-file (vazio quando a opção não foi usada).
pub fn known_vulns(id: &Identified, custom: &[CustomRule]) -> Vec<Finding> {
    let builtin = RULES.iter().filter(|r| r.product == id.name).map(|r| {
        (
            r.min.to_string(),
            r.fixed.to_string(),
            r.cve.to_string(),
            r.severity,
            r.note.to_string(),
        )
    });
    let extra = custom.iter().filter(|r| r.product == id.name).map(|r| {
        (
            r.min.clone(),
            r.fixed.clone(),
            r.cve.clone(),
            validated_severity(&r.severity),
            r.note.clone(),
        )
    });

    builtin
        .chain(extra)
        .filter(|(min, fixed, ..)| {
            compare_versions(&id.version, min) != Ordering::Less
                && compare_versions(&id.version, fixed) == Ordering::Less
        })
        .map(|(_, _, cve, severity, note)| Finding {
            cves: vec![cve],
            severity,
            note,
            basis: "versão anunciada",
        })
        .collect()
}

/// Nome do serviço que costuma usar a porta. É só presunção: nada foi confirmado.
pub fn well_known_service(port: u16, protocol: &str) -> Option<&'static str> {
    Some(match (protocol, port) {
        (_, 53) => "DNS",
        ("udp", 67 | 68) => "DHCP",
        ("udp", 69) => "TFTP",
        ("udp", 123) => "NTP",
        ("udp", 161) => "SNMP",
        ("udp", 500) => "IKE/IPsec",
        ("udp", 1900) => "SSDP/UPnP",
        ("udp", 5353) => "mDNS",
        ("tcp", 21) => "FTP",
        ("tcp", 22) => "SSH",
        ("tcp", 23) => "Telnet",
        ("tcp", 25) => "SMTP",
        ("tcp", 80 | 8000 | 8080) => "HTTP",
        ("tcp", 110) => "POP3",
        ("tcp", 111) => "RPCbind",
        ("tcp", 135) => "MSRPC",
        ("tcp", 139 | 445) => "SMB",
        ("tcp", 143) => "IMAP",
        ("tcp", 443 | 8443) => "HTTPS",
        ("tcp", 465) => "SMTPS",
        ("tcp", 993) => "IMAPS",
        ("tcp", 995) => "POP3S",
        ("tcp", 1433) => "MSSQL",
        ("tcp", 1521) => "Oracle",
        ("tcp", 2049) => "NFS",
        ("tcp", 3306) => "MySQL",
        ("tcp", 3389) => "RDP",
        ("tcp", 5432) => "PostgreSQL",
        ("tcp", 5900) => "VNC",
        ("tcp", 6379) => "Redis",
        ("tcp", 9200) => "Elasticsearch",
        ("tcp", 27017) => "MongoDB",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Atalho: CVEs que a base local atribui a um banner.
    fn cves(banner: &str) -> Vec<String> {
        identify(banner)
            .map(|id| {
                known_vulns(&id, &[])
                    .into_iter()
                    .flat_map(|f| f.cves)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn regra_externa_complementa_a_base_embutida() {
        let id = identify("Server: Apache/2.4.52").unwrap();
        assert!(cves("Server: Apache/2.4.52").is_empty()); // nada na base embutida
        let custom = vec![CustomRule {
            product: "Apache httpd".into(),
            min: "2.4.52".into(),
            fixed: "2.4.53".into(),
            cve: "CVE-TESTE-0001".into(),
            severity: "Alta".into(),
            note: "regra de teste".into(),
        }];
        let found = known_vulns(&id, &custom);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cves, ["CVE-TESTE-0001"]);
    }

    #[test]
    fn versao_com_sufixo_de_distro_nao_e_capturada_no_sufixo() {
        // O "-1ubuntu1" não deve virar parte da versão comparada.
        assert_eq!(
            cves("Server: Apache/2.4.49-1ubuntu1"),
            ["CVE-2021-41773", "CVE-2021-42013"]
        );
    }

    #[test]
    fn versoes_sao_comparadas_como_numeros() {
        assert_eq!(compare_versions("1.9.0", "1.12.1"), Ordering::Less);
        assert_eq!(compare_versions("2.4", "2.4.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.3.3b", "1.3.3c"), Ordering::Less);
        assert_eq!(compare_versions("1.3.3", "1.3.3a"), Ordering::Less);
    }

    #[test]
    fn openssh_nas_bordas_das_faixas() {
        // CVE-2016-10009 foi corrigido na 7.4 e é do ssh-agent: não pode aparecer aqui.
        assert_eq!(cves("SSH-2.0-OpenSSH_7.4"), ["CVE-2018-15473"]);
        assert!(cves("SSH-2.0-OpenSSH_7.8").is_empty());
        assert_eq!(cves("SSH-2.0-OpenSSH_9.7p1 Debian-1"), ["CVE-2024-6387"]);
        assert!(cves("SSH-2.0-OpenSSH_9.8").is_empty());
    }

    #[test]
    fn nginx_corrigido_nao_e_acusado() {
        assert!(cves("Server: nginx/1.12.0").contains(&"CVE-2017-7529".to_string()));
        assert!(cves("Server: nginx/1.9.0").contains(&"CVE-2017-7529".to_string()));
        assert!(!cves("Server: nginx/1.12.1").contains(&"CVE-2017-7529".to_string()));
        assert!(!cves("Server: nginx/1.17.0").contains(&"CVE-2017-7529".to_string()));
        assert!(cves("Server: nginx/1.20.1").is_empty());
    }

    #[test]
    fn apache_2_4_49_50_e_51() {
        assert_eq!(
            cves("Server: Apache/2.4.49 (Unix)"),
            ["CVE-2021-41773", "CVE-2021-42013"]
        );
        assert_eq!(cves("Server: Apache/2.4.50"), ["CVE-2021-42013"]);
        assert!(cves("Server: Apache/2.4.51").is_empty());
    }

    #[test]
    fn proftpd_considera_a_letra_da_versao() {
        assert_eq!(cves("220 ProFTPD 1.3.3b Server"), ["CVE-2010-4221"]);
        assert!(cves("220 ProFTPD 1.3.3c Server").is_empty());
        assert_eq!(cves("220 ProFTPD 1.3.5 Server"), ["CVE-2015-3306"]);
    }

    #[test]
    fn banner_desconhecido_nao_identifica_nada() {
        assert_eq!(identify("220 bem-vindo"), None);
    }
}
