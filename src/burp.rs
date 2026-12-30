// Cliente mínimo da API REST do Burp Suite (Professional/Enterprise, extensão/recurso
// "REST API" ligado nas configurações do Burp), para disparar uma varredura ativa contra
// um serviço HTTP(S) já encontrado pelo Víbora.
//
// ⚠️ AVISO DE CONFIANÇA: escrito a partir da documentação pública da API do Burp, de
// memória — NÃO havia uma instância do Burp com a API ligada neste ambiente de
// desenvolvimento para testar contra o serviço real, e não há como ter: é software
// comercial, sem imagem redistribuível para um laboratório público. Só foi validado que o
// código compila e que o parser abaixo lê corretamente o formato de resposta documentado;
// trate como experimental e desligado por padrão (`--burp`).
//
// Quem quer o mesmo recurso (disparar uma varredura ativa contra uma porta HTTP(S)
// encontrada) com uma validação ao vivo de verdade: veja `--zap`/`src/zap.rs`, que faz o
// mesmo contra o OWASP ZAP (open-source, testado de verdade contra uma instância real).
//
// Por desenho da própria API do Burp, isto só DISPARA a varredura e devolve onde
// acompanhá-la — uma varredura ativa de verdade leva minutos a horas, então o Víbora não
// fica esperando pelo resultado.

use std::time::Duration;

use serde::Deserialize;

fn short_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "tempo esgotado".to_string()
    } else if e.is_connect() {
        "falha de conexão".to_string()
    } else {
        e.to_string()
    }
}

pub struct BurpClient {
    http: reqwest::Client,
    /// URL base da API, ex. "http://127.0.0.1:1337".
    base_url: String,
    api_key: String,
}

impl BurpClient {
    pub fn new(base_url: String, api_key: String) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| short_error(&e))?;
        Ok(BurpClient {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    /// Dispara uma varredura ativa contra `target_url` e devolve a URL de acompanhamento
    /// (o Burp a manda no cabeçalho `Location` da resposta 201).
    pub async fn start_scan(&self, target_url: &str) -> Result<String, String> {
        let url = format!("{}/{}/v0.1/scan", self.base_url, self.api_key);
        let response = self
            .http
            .post(&url)
            .json(&serde_json::json!({ "urls": [target_url] }))
            .send()
            .await
            .map_err(|e| format!("falha ao acessar a API do Burp: {}", short_error(&e)))?;
        let status = response.status();
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!(
                "Burp respondeu {status}{}",
                if body.is_empty() {
                    String::new()
                } else {
                    format!(": {body}")
                }
            ));
        }
        location.ok_or_else(|| "Burp aceitou a varredura, mas não devolveu onde acompanhá-la (cabeçalho Location ausente)".to_string())
    }

    /// Consulta o andamento/achados de uma varredura já disparada (URL devolvida por
    /// `start_scan`). Não bloqueia esperando terminar: é só uma foto do momento.
    ///
    /// O Víbora não chama isto sozinho (uma varredura ativa do Burp leva minutos a horas,
    /// longe demais para esperar numa execução da CLI): fica pronto para quem quiser
    /// consultar depois, manualmente, com a URL que `start_scan` devolveu.
    #[allow(dead_code)]
    pub async fn scan_status(&self, scan_task_url: &str) -> Result<BurpScanStatus, String> {
        let response = self.http.get(scan_task_url).send().await.map_err(|e| {
            format!(
                "falha ao consultar a varredura no Burp: {}",
                short_error(&e)
            )
        })?;
        if !response.status().is_success() {
            return Err(format!("Burp respondeu {}", response.status()));
        }
        parse_scan_status(&response.text().await.map_err(|e| short_error(&e))?)
    }
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Default)]
pub struct BurpIssue {
    pub name: String,
    pub severity: String,
    pub confidence: String,
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Default)]
pub struct BurpScanStatus {
    pub status: String,
    pub issues: Vec<BurpIssue>,
}

fn parse_scan_status(body: &str) -> Result<BurpScanStatus, String> {
    #[derive(Deserialize)]
    struct Root {
        scan_status: String,
        #[serde(default)]
        issue_events: Vec<IssueEvent>,
    }
    #[derive(Deserialize)]
    struct IssueEvent {
        issue: Issue,
    }
    #[derive(Deserialize)]
    struct Issue {
        name: String,
        severity: String,
        confidence: String,
    }
    let root: Root =
        serde_json::from_str(body).map_err(|e| format!("resposta inesperada do Burp: {e}"))?;
    Ok(BurpScanStatus {
        status: root.scan_status,
        issues: root
            .issue_events
            .into_iter()
            .map(|e| BurpIssue {
                name: e.issue.name,
                severity: e.issue.severity,
                confidence: e.issue.confidence,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Formato documentado de `GET /{api-key}/v0.1/scan/{task-id}` — construído à mão a
    /// partir da especificação da API, não capturado de uma instância real.
    #[test]
    fn interpreta_status_e_achados_da_varredura() {
        let body = r#"{
            "scan_status": "succeeded",
            "issue_events": [
                { "issue": { "name": "Cross-site scripting (reflected)", "severity": "High", "confidence": "Certain" } },
                { "issue": { "name": "TLS cookie without secure flag set", "severity": "Low", "confidence": "Firm" } }
            ]
        }"#;
        let status = parse_scan_status(body).unwrap();
        assert_eq!(status.status, "succeeded");
        assert_eq!(status.issues.len(), 2);
        assert_eq!(status.issues[0].severity, "High");
    }

    #[test]
    fn varredura_sem_achados_ainda_e_valida() {
        let status = parse_scan_status(r#"{"scan_status": "running"}"#).unwrap();
        assert_eq!(status.status, "running");
        assert!(status.issues.is_empty());
    }

    #[test]
    fn resposta_invalida_e_erro() {
        assert!(parse_scan_status("não é json").is_err());
    }
}
