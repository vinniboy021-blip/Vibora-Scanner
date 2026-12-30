// Cliente da API REST do OWASP ZAP, para disparar uma varredura ativa contra um serviço
// HTTP(S) já encontrado pelo Víbora — o mesmo papel de src/burp.rs, mas contra um scanner
// open-source de verdade, que dá para baixar e rodar (imagem oficial `zaproxy/zap-stable`).
//
// Ao contrário de msf.rs/burp.rs, ESTE CLIENTE FOI VALIDADO AO VIVO: subiu um ZAP real em
// Docker, chamou `accessUrl` e `ascan/action/scan` contra um servidor HTTP de teste, e
// conferiu o formato de resposta de `ascan/view/status` e `core/view/alerts` — são os
// usados abaixo. Veja `lab/docker-compose.yml` para subir o mesmo ZAP usado nesse teste.
//
// Por que `accessUrl` antes de `ascan`: o ZAP só varre URLs que já estão na sua árvore de
// sites; pedir `ascan` direto numa URL nunca visitada falha com "URL Not Found in the Scan
// Tree". `accessUrl` faz o ZAP buscar a URL uma vez, só para cadastrá-la.
//
// Como o Burp, isto só DISPARA a varredura: uma varredura ativa de verdade leva minutos a
// horas, então o Víbora não fica esperando o resultado.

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

pub struct ZapClient {
    http: reqwest::Client,
    /// URL base do daemon do ZAP, ex. "http://127.0.0.1:8090".
    base_url: String,
    api_key: String,
}

impl ZapClient {
    pub fn new(base_url: String, api_key: String) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| short_error(&e))?;
        Ok(ZapClient {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    async fn get_json(
        &self,
        path: &str,
        extra: &[(&str, &str)],
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}{}", self.base_url, path);
        let mut query: Vec<(&str, &str)> = vec![("apikey", &self.api_key)];
        query.extend_from_slice(extra);
        let response = self
            .http
            .get(&url)
            .query(&query)
            .send()
            .await
            .map_err(|e| format!("falha ao acessar o ZAP: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("ZAP respondeu {}", response.status()));
        }
        let body = response.text().await.map_err(|e| short_error(&e))?;
        let value: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| format!("resposta inesperada do ZAP: {e}"))?;
        if let Some(code) = value.get("code").and_then(|c| c.as_str()) {
            let msg = value
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or(code);
            return Err(format!("ZAP recusou: {msg}"));
        }
        Ok(value)
    }

    /// Cadastra `target_url` na árvore de sites do ZAP (requisito do `ascan`) e dispara a
    /// varredura ativa. Devolve a URL para consultar o andamento depois.
    pub async fn start_scan(&self, target_url: &str) -> Result<String, String> {
        self.get_json("/JSON/core/action/accessUrl/", &[("url", target_url)])
            .await?;
        let reply = self
            .get_json(
                "/JSON/ascan/action/scan/",
                &[("url", target_url), ("recurse", "false")],
            )
            .await?;
        let scan_id = reply
            .get("scan")
            .and_then(|v| v.as_str())
            .ok_or("ZAP aceitou a varredura, mas não devolveu um id (campo 'scan' ausente)")?;
        Ok(format!(
            "{}/JSON/ascan/view/status/?scanId={}",
            self.base_url, scan_id
        ))
    }

    /// Consulta o andamento (0–100) e os achados já encontrados até agora. Não bloqueia
    /// esperando terminar, e o Víbora não chama isto sozinho (mesmo motivo do Burp): fica
    /// pronto para quem quiser consultar depois, manualmente.
    #[allow(dead_code)]
    pub async fn scan_status(&self, status_url: &str) -> Result<ZapScanStatus, String> {
        let response = self
            .http
            .get(status_url)
            .query(&[("apikey", &self.api_key)])
            .send()
            .await
            .map_err(|e| format!("falha ao consultar a varredura no ZAP: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("ZAP respondeu {}", response.status()));
        }
        parse_status(&response.text().await.map_err(|e| short_error(&e))?)
    }

    /// Lista os achados (`alerts`) já registrados para uma URL. Como `scan_status`, não é
    /// chamada automaticamente pelo Víbora — fica pronta para consulta manual depois.
    #[allow(dead_code)]
    pub async fn alerts(&self, target_url: &str) -> Result<Vec<ZapAlert>, String> {
        let url = format!("{}/JSON/core/view/alerts/", self.base_url);
        let response = self
            .http
            .get(&url)
            .query(&[("apikey", self.api_key.as_str()), ("baseurl", target_url)])
            .send()
            .await
            .map_err(|e| format!("falha ao consultar achados no ZAP: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("ZAP respondeu {}", response.status()));
        }
        parse_alerts(&response.text().await.map_err(|e| short_error(&e))?)
    }
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Default)]
pub struct ZapScanStatus {
    pub percent_complete: u8,
}

fn parse_status(body: &str) -> Result<ZapScanStatus, String> {
    #[derive(Deserialize)]
    struct Root {
        status: String,
    }
    let root: Root =
        serde_json::from_str(body).map_err(|e| format!("resposta inesperada do ZAP: {e}"))?;
    let percent_complete = root
        .status
        .parse()
        .map_err(|_| format!("status inesperado do ZAP: '{}'", root.status))?;
    Ok(ZapScanStatus { percent_complete })
}

/// Um achado (`alert`) relatado pelo ZAP.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Default)]
pub struct ZapAlert {
    pub name: String,
    pub risk: String,
    pub confidence: String,
}

fn parse_alerts(body: &str) -> Result<Vec<ZapAlert>, String> {
    #[derive(Deserialize)]
    struct Root {
        alerts: Vec<ZapAlert>,
    }
    let root: Root =
        serde_json::from_str(body).map_err(|e| format!("resposta inesperada do ZAP: {e}"))?;
    Ok(root.alerts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Formato real de `GET /JSON/ascan/view/status/` — capturado ao vivo contra um ZAP
    /// 2.17.1 real, não escrito só a partir da documentação.
    #[test]
    fn interpreta_status_real_do_zap() {
        let status = parse_status(r#"{"status":"33"}"#).unwrap();
        assert_eq!(status.percent_complete, 33);
    }

    #[test]
    fn status_invalido_e_erro() {
        assert!(parse_status(r#"{"status":"concluido"}"#).is_err());
    }

    /// Recorte do formato real de `GET /JSON/core/view/alerts/` — capturado ao vivo (os
    /// campos extras como `cweid`/`tags`/`solution` existem na resposta real, mas não são
    /// usados aqui, então o parser os ignora sem falhar, graças ao `#[serde(deny_unknown_fields)]`
    /// NÃO estar presente).
    #[test]
    fn interpreta_achados_reais_do_zap() {
        let body = r#"{"alerts":[
            {"name":"Missing Anti-clickjacking Header","risk":"Medium","confidence":"Medium","other":"ignorado"},
            {"name":"Content Security Policy (CSP) Header Not Set","risk":"Medium","confidence":"High"}
        ]}"#;
        let alerts = parse_alerts(body).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].name, "Missing Anti-clickjacking Header");
        assert_eq!(alerts[0].risk, "Medium");
    }

    #[test]
    fn resposta_de_erro_do_zap_e_detectada() {
        let body = r#"{"code":"url_not_found","message":"URL Not Found in the Scan Tree"}"#;
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            value.get("code").and_then(|c| c.as_str()),
            Some("url_not_found")
        );
    }
}
