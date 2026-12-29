// Consulta opcional ao NVD (National Vulnerability Database) por produto e versão.
// Só o CPE (ex.: "apache:http_server:2.4.49") é enviado, nunca o endereço do alvo.
// Falhas são devolvidas como erro: "não consegui consultar" é diferente de "nada encontrado".
// Respostas ficam em cache em disco por 24h: o NVD público limita a taxa de consultas, e
// o mesmo CPE aparece com frequência em varreduras maiores ou em execuções repetidas.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CACHE_TTL_SECS: u64 = 24 * 3600;

/// Vulnerabilidade devolvida pelo NVD.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OnlineVuln {
    pub id: String,
    pub score: Option<f32>,
    pub summary: String,
}

// Estruturas que espelham apenas a parte do JSON do NVD que usamos.
#[derive(Deserialize)]
struct Response {
    vulnerabilities: Vec<Item>,
}
#[derive(Deserialize)]
struct Item {
    cve: Cve,
}
#[derive(Deserialize)]
struct Cve {
    id: String,
    #[serde(default)]
    descriptions: Vec<Description>,
    #[serde(default)]
    metrics: Metrics,
}
#[derive(Deserialize)]
struct Description {
    lang: String,
    value: String,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Metrics {
    cvss_metric_v40: Vec<Metric>,
    cvss_metric_v31: Vec<Metric>,
    cvss_metric_v30: Vec<Metric>,
    cvss_metric_v2: Vec<Metric>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    cvss_data: CvssData,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    base_score: f32,
}

/// Converte a resposta, ordenando da maior para a menor pontuação CVSS.
fn parse(body: &str) -> Result<Vec<OnlineVuln>, String> {
    let response: Response = serde_json::from_str(body)
        .map_err(|_| "resposta do NVD em formato inesperado".to_string())?;
    let mut list: Vec<OnlineVuln> = response
        .vulnerabilities
        .into_iter()
        .map(|item| {
            let m = item.cve.metrics;
            // Usa a versão mais recente do CVSS disponível.
            let score = [
                m.cvss_metric_v40,
                m.cvss_metric_v31,
                m.cvss_metric_v30,
                m.cvss_metric_v2,
            ]
            .iter()
            .find_map(|metrics| metrics.first())
            .map(|metric| metric.cvss_data.base_score);
            let summary = item.cve.descriptions.into_iter().find(|d| d.lang == "en");
            OnlineVuln {
                id: crate::probes::sanitize(&item.cve.id),
                score,
                summary: summary
                    .map(|d| crate::probes::sanitize(&d.value))
                    .unwrap_or_default(),
            }
        })
        .collect();
    list.sort_by(|a, b| b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)));
    Ok(list)
}

/// Reduz um erro de rede (reqwest costuma incluir a cadeia inteira de causas, com a URL
/// completa) à primeira frase, mais curta e sem detalhes irrelevantes para o relatório.
fn short_error(e: &(impl std::error::Error + ?Sized)) -> String {
    e.source().map(short_error).unwrap_or_else(|| e.to_string())
}

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    fetched_at: u64,
    result: Result<Vec<OnlineVuln>, String>,
}

/// Cache em disco, um arquivo JSON por processo de varredura (lido uma vez, no início).
struct Cache {
    path: Option<PathBuf>,
    entries: HashMap<String, CacheEntry>,
}

impl Cache {
    fn load() -> Self {
        let path = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .map(|dir| dir.join("vibora").join("nvd_cache.json"));
        let entries = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Cache { path, entries }
    }

    fn get(&self, cpe: &str) -> Option<Result<Vec<OnlineVuln>, String>> {
        let entry = self.entries.get(cpe)?;
        let age = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs()
            .saturating_sub(entry.fetched_at);
        (age < CACHE_TTL_SECS).then(|| entry.result.clone())
    }

    fn put(&mut self, cpe: String, result: Result<Vec<OnlineVuln>, String>) {
        let fetched_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.insert(cpe, CacheEntry { fetched_at, result });
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(&self.entries) {
            let _ = std::fs::write(path, json);
        }
    }
}

/// Cliente do NVD, com cache em disco embutido.
pub struct Nvd {
    client: reqwest::Client,
    url: String,
    api_key: Option<String>,
    cache: std::sync::Mutex<Cache>,
}

impl Nvd {
    /// A chave opcional vem do ambiente, para não aparecer no histórico do shell.
    pub fn new(url: String) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| short_error(&e))?;
        Ok(Nvd {
            client,
            url,
            api_key: std::env::var("NVD_API_KEY").ok(),
            cache: std::sync::Mutex::new(Cache::load()),
        })
    }

    /// Intervalo entre consultas que respeita o limite público do NVD
    /// (5 a cada 30 s sem chave, 50 com chave).
    pub fn pause(&self) -> Duration {
        Duration::from_millis(if self.api_key.is_some() { 700 } else { 6500 })
    }

    /// Busca as vulnerabilidades que afetam um CPE com versão. Consulta o cache primeiro;
    /// só acessa a rede, e só então respeita `pause()`, em caso de ausência/expiração.
    pub async fn lookup(&self, cpe: &str) -> Result<Vec<OnlineVuln>, String> {
        if let Some(cached) = self.cache.lock().unwrap().get(cpe) {
            return cached;
        }
        let result = self.fetch(cpe).await;
        self.cache
            .lock()
            .unwrap()
            .put(cpe.to_string(), result.clone());
        result
    }

    async fn fetch(&self, cpe: &str) -> Result<Vec<OnlineVuln>, String> {
        let mut request = self
            .client
            .get(&self.url)
            .query(&[("virtualMatchString", cpe)]);
        if let Some(key) = &self.api_key {
            request = request.header("apiKey", key);
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("falha ao acessar o NVD: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("NVD respondeu {}", response.status()));
        }
        parse(&response.text().await.map_err(|e| short_error(&e))?)
    }

    /// Grava o cache atualizado em disco. Chamar ao final da execução.
    pub fn persist(&self) {
        self.cache.lock().unwrap().save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreta_e_ordena_resposta_do_nvd() {
        let body = r#"{"totalResults":2,"vulnerabilities":[
            {"cve":{"id":"CVE-1","descriptions":[{"lang":"en","value":"baixa"}],
                "metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":4.3}}]}}},
            {"cve":{"id":"CVE-2","descriptions":[{"lang":"es","value":"x"},{"lang":"en","value":"alta"}],
                "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}}]}"#;
        let list = parse(body).unwrap();
        assert_eq!(
            (list[0].id.as_str(), list[0].score, list[0].summary.as_str()),
            ("CVE-2", Some(9.8), "alta")
        );
        assert_eq!(list[1].score, Some(4.3));
    }

    #[test]
    fn resposta_invalida_e_erro_e_nao_lista_vazia() {
        assert!(parse("<html>bloqueado</html>").is_err());
        assert!(parse("{}").is_err());
    }

    #[test]
    fn cache_expira_apos_o_ttl() {
        let mut cache = Cache {
            path: None,
            entries: HashMap::new(),
        };
        cache.entries.insert(
            "cpe:x".to_string(),
            CacheEntry {
                fetched_at: 0,
                result: Ok(vec![]),
            }, // época Unix: há décadas, expirado
        );
        assert!(cache.get("cpe:x").is_none());
        cache.put("cpe:y".to_string(), Ok(vec![]));
        assert_eq!(cache.get("cpe:y"), Some(Ok(vec![])));
    }
}
