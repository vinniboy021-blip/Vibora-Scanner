// Relatório em texto, JSON, Markdown e HTML. Todo texto vindo do alvo é tratado como
// hostil: caracteres de controle já saem em probes::sanitize, e aqui cada formato aplica
// o próprio escape para que um banner não injete HTML nem quebre tabelas.

use std::fmt::Write;

use colored::{ColoredString, Colorize};

use crate::fingerprints::Finding;
use crate::intel::HostIntel;
use crate::scanner::{PortResult, Report};

/// Máximo de CVEs online mostrados por porta fora do JSON (que traz a lista completa).
const MAX_ONLINE: usize = 10;

/// Peso para ordenar gravidades.
fn rank(severity: &str) -> u8 {
    match severity {
        "Crítica" => 4,
        "Alta" => 3,
        "Média" => 2,
        "Baixa" => 1,
        _ => 0,
    }
}

/// Aplica ao terminal a cor correspondente à gravidade.
fn colorize(severity: &str) -> ColoredString {
    match severity {
        "Crítica" => severity.red().bold(),
        "Alta" => severity.red(),
        "Média" => severity.yellow(),
        _ => severity.normal(),
    }
}

/// Achados da porta, do mais grave para o menos grave.
fn sorted_findings(r: &PortResult) -> Vec<&Finding> {
    let mut list: Vec<&Finding> = r.findings.iter().collect();
    list.sort_by_key(|f| std::cmp::Reverse(rank(f.severity)));
    list
}

/// "nome (ip)" ou só o IP.
fn host_label(r: &PortResult) -> String {
    match &r.hostname {
        Some(name) => format!("{name} ({})", r.ip),
        None => r.ip.to_string(),
    }
}

fn cve_label(f: &Finding) -> String {
    if f.cves.is_empty() {
        "sem CVE".to_string()
    } else {
        f.cves.join(", ")
    }
}

/// Linhas de detalhe compartilhadas pelos formatos texto, Markdown e HTML, para o que
/// Shodan/VirusTotal já sabiam sobre um host, independente desta varredura.
fn intel_lines(h: &HostIntel) -> Vec<String> {
    let mut lines = Vec::new();
    match &h.shodan {
        Some(s) if s.org.is_some() || !s.ports.is_empty() || !s.vulns.is_empty() => {
            let mut parts = Vec::new();
            if let Some(org) = &s.org {
                parts.push(format!("org: {org}"));
            }
            if let Some(os) = &s.os {
                parts.push(format!("SO: {os}"));
            }
            if !s.ports.is_empty() {
                parts.push(format!(
                    "portas já indexadas: {}",
                    s.ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !s.vulns.is_empty() {
                parts.push(format!("CVEs indexadas: {}", s.vulns.join(", ")));
            }
            lines.push(format!("Shodan: {}", parts.join(" · ")));
        }
        Some(_) => lines.push("Shodan: sem registro".to_string()),
        None => {}
    }
    if let Some(e) = &h.shodan_error {
        lines.push(format!("Shodan: erro - {e}"));
    }
    if let Some(v) = &h.virustotal {
        lines.push(format!(
            "VirusTotal: {} motor(es) maliciosos, {} suspeito(s), reputação {}",
            v.malicious, v.suspicious, v.reputation
        ));
    }
    if let Some(e) = &h.virustotal_error {
        lines.push(format!("VirusTotal: erro - {e}"));
    }
    lines
}

/// Linhas de detalhe compartilhadas pelos formatos texto, Markdown e HTML.
fn details(r: &PortResult) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(banner) = &r.banner {
        lines.push(format!("banner: {banner}"));
    }
    if let Some(tls) = &r.tls {
        lines.push(format!(
            "{}: CN={}, emissor={}, válido até {}",
            tls.protocol,
            tls.subject_cn.as_deref().unwrap_or("?"),
            tls.issuer_cn.as_deref().unwrap_or("?"),
            tls.not_after
        ));
    }
    if let Some(e) = &r.tls_error {
        lines.push(format!(
            "TLS não inspecionado: {e} (o servidor pode só aceitar TLS 1.1 ou anterior)"
        ));
    }
    if let Some(os) = &r.os_guess {
        lines.push(format!("SO: {os}"));
    }
    if let Some(e) = &r.online_error {
        lines.push(format!(
            "consulta online FALHOU, CVEs do NVD desconhecidos: {e}"
        ));
    }
    for v in r.online_vulns.iter().take(MAX_ONLINE) {
        let score = v.score.map_or("?".to_string(), |s| format!("{s:.1}"));
        lines.push(format!("NVD {} (CVSS {score}): {}", v.id, v.summary));
    }
    if r.online_vulns.len() > MAX_ONLINE {
        lines.push(format!(
            "NVD: mais {} CVE(s); use --format json",
            r.online_vulns.len() - MAX_ONLINE
        ));
    }
    for m in r.msf_exploits.iter().take(MAX_ONLINE) {
        lines.push(format!(
            "Metasploit (experimental): {} ({})",
            m.fullname,
            m.rank.as_deref().unwrap_or("rank desconhecido")
        ));
    }
    if let Some(e) = &r.msf_error {
        lines.push(format!("Metasploit (experimental): erro - {e}"));
    }
    if let Some(task_id) = &r.burp_scan {
        lines.push(format!(
            "Burp (experimental): varredura ativa disparada (tarefa {task_id}); acompanhe com BurpClient::scan_status, usando BURP_URL/BURP_API_KEY"
        ));
    }
    if let Some(e) = &r.burp_error {
        lines.push(format!("Burp (experimental): erro - {e}"));
    }
    if let Some(status_url) = &r.zap_scan {
        lines.push(format!(
            "OWASP ZAP: varredura ativa disparada, acompanhe em {status_url}"
        ));
    }
    if let Some(e) = &r.zap_error {
        lines.push(format!("OWASP ZAP: erro - {e}"));
    }
    lines
}

/// Resumo e ressalvas: deixa explícito o que a varredura não conseguiu determinar.
fn summary(report: &Report) -> Vec<String> {
    let s = &report.stats;
    let findings: usize = report.ports.iter().map(|r| r.findings.len()).sum();
    let mut lines = vec![format!(
        "{} porta(s) aberta(s), {findings} achado(s); {} fechada(s), {} TCP sem resposta.",
        report.ports.len(),
        s.closed,
        s.tcp_no_reply
    )];
    if s.local_errors > 0 {
        lines.push(format!(
            "{} tentativa(s) NÃO foram feitas por erro local; o resultado está incompleto.",
            s.local_errors
        ));
    }
    if s.udp_no_reply > 0 {
        lines.push(format!(
            "{} porta(s) UDP sem resposta: podem estar abertas ou filtradas.",
            s.udp_no_reply
        ));
    }
    if report
        .ports
        .iter()
        .any(|r| r.findings.iter().any(|f| f.basis == "versão anunciada"))
    {
        lines.push("Achados por versão anunciada são potenciais: distribuições corrigem falhas sem mudar a versão.".into());
    }
    lines
        .push("A base local é pequena: ausência de achado não significa ausência de falha.".into());
    lines.extend(report.warnings.iter().map(|w| format!("AVISO: {w}")));
    lines
}

/// Texto colorido para o terminal.
pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    if !report.host_intel.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            "== Inteligência externa (Shodan/VirusTotal) =="
                .cyan()
                .bold()
        );
        for h in &report.host_intel {
            for line in intel_lines(h) {
                let _ = writeln!(out, "{}: {}", h.ip, line.dimmed());
            }
        }
    }
    let mut last_host = String::new();
    for r in &report.ports {
        let host = host_label(r);
        if host != last_host {
            let _ = writeln!(out, "\n== {} ==", host.cyan().bold());
            last_host = host;
        }
        let _ = writeln!(
            out,
            "{} {}/{}  {}",
            "[ABERTA]".green().bold(),
            r.port,
            r.protocol,
            r.service.cyan()
        );
        for line in details(r) {
            let _ = writeln!(out, "    {}", line.dimmed());
        }
        for f in sorted_findings(r) {
            let _ = writeln!(
                out,
                "    ! [{}] {} - {} ({})",
                colorize(f.severity),
                cve_label(f),
                f.note,
                f.basis
            );
        }
    }
    let _ = writeln!(out);
    for line in summary(report) {
        let _ = writeln!(out, "{line}");
    }
    out
}

/// JSON completo, para integração com outras ferramentas.
pub fn render_json(report: &Report) -> serde_json::Result<String> {
    serde_json::to_string_pretty(report)
}

/// Escapa os caracteres com significado em Markdown ou HTML embutido.
fn escape_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '|' | '`' | '*' | '_' | '[' | ']' | '!' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Escapa texto para uso em conteúdo HTML.
fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Markdown: uma seção por porta aberta.
pub fn render_markdown(report: &Report) -> String {
    let mut out = String::from("# Relatório de varredura\n\n");
    for line in summary(report) {
        let _ = writeln!(out, "- {}", escape_md(&line));
    }
    if !report.host_intel.is_empty() {
        out.push_str("\n## Inteligência externa (Shodan/VirusTotal)\n\n");
        for h in &report.host_intel {
            for line in intel_lines(h) {
                let _ = writeln!(out, "- **{}**: {}", escape_md(&h.ip), escape_md(&line));
            }
        }
    }
    for r in &report.ports {
        let _ = writeln!(
            out,
            "\n## {} · {}/{} · {}\n",
            escape_md(&host_label(r)),
            r.port,
            r.protocol,
            escape_md(&r.service)
        );
        for line in details(r) {
            let _ = writeln!(out, "- {}", escape_md(&line));
        }
        if !r.findings.is_empty() {
            out.push_str("\n| Gravidade | CVE | Descrição | Evidência |\n|---|---|---|---|\n");
            for f in sorted_findings(r) {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    f.severity,
                    cve_label(f),
                    escape_md(&f.note),
                    f.basis
                );
            }
        }
    }
    out
}

/// HTML autocontido, sem recursos externos.
pub fn render_html(report: &Report) -> String {
    let mut rows = String::new();
    for r in &report.ports {
        let list = |items: Vec<String>| {
            items
                .iter()
                .map(|i| format!("<li>{}</li>", escape_html(i)))
                .collect::<String>()
        };
        let findings = sorted_findings(r)
            .iter()
            .map(|f| {
                format!(
                    "[{}] {} - {} ({})",
                    f.severity,
                    cve_label(f),
                    f.note,
                    f.basis
                )
            })
            .collect();
        let _ = writeln!(
            rows,
            "<tr><td>{}</td><td>{}/{}</td><td>{}</td><td><ul>{}</ul></td><td><ul>{}</ul></td></tr>",
            escape_html(&host_label(r)),
            r.port,
            r.protocol,
            escape_html(&r.service),
            list(findings),
            list(details(r))
        );
    }
    let notes: String = summary(report)
        .iter()
        .map(|l| format!("<p>{}</p>", escape_html(l)))
        .collect();
    let intel_section = if report.host_intel.is_empty() {
        String::new()
    } else {
        let items: String = report
            .host_intel
            .iter()
            .flat_map(|h| {
                intel_lines(h)
                    .into_iter()
                    .map(move |line| (h.ip.clone(), line))
            })
            .map(|(ip, line)| {
                format!(
                    "<li><b>{}</b>: {}</li>",
                    escape_html(&ip),
                    escape_html(&line)
                )
            })
            .collect();
        format!("<h2>Inteligência externa (Shodan/VirusTotal)</h2><ul>{items}</ul>")
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório de varredura</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color-scheme: light dark; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #8886; padding: .5rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }}
ul {{ margin: 0; padding-left: 1.1rem; }}
</style>
</head>
<body>
<h1>Relatório de varredura</h1>
{notes}
{intel_section}
<table>
<tr><th>Host</th><th>Porta</th><th>Serviço</th><th>Achados</th><th>Detalhes</th></tr>
{rows}</table>
</body>
</html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texto_do_alvo_nao_injeta_html_nem_quebra_tabela() {
        assert_eq!(
            escape_html("<img src=x onerror='a'>"),
            "&lt;img src=x onerror=&#39;a&#39;&gt;"
        );
        assert_eq!(escape_md("a|b<script>"), "a\\|b&lt;script&gt;");
    }

    #[test]
    fn udp_sem_resposta_aparece_no_resumo() {
        let mut report = Report::default();
        report.stats.udp_no_reply = 2;
        assert!(summary(&report)
            .iter()
            .any(|l| l.contains("2 porta(s) UDP sem resposta")));
    }
}
