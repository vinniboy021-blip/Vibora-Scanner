// Interface web local: uma página só (HTML+JS embutidos no binário) que fala com uma API
// própria para configurar e rodar a mesma varredura que a CLI faz, via src/pipeline.rs.
//
// Não há ambiente gráfico de verdade disponível onde isto roda (servidor/container sem
// X11/Wayland), então uma GUI nativa (GTK/Qt) não teria onde aparecer nem como ser testada
// de ponta a ponta. Uma UI web local, por outro lado, roda e pode ser verificada com um
// simples `curl`, além de funcionar igual em qualquer máquina com navegador.

use axum::extract::Json;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use colored::Colorize;
use serde::Deserialize;
use tokio::net::TcpListener;

use crate::{pipeline, report, scanner::DiscoverKind};

const INDEX_HTML: &str = include_str!("gui/index.html");

/// Corpo aceito por `POST /api/scan`: espelha `pipeline::ScanOptions`, mas com tudo opcional
/// (exceto o alvo) para que o formulário possa deixar campos em branco e usar o padrão da CLI.
#[derive(Deserialize)]
struct ScanRequest {
    target: String,
    ports: Option<String>,
    udp_ports: Option<String>,
    exclude_hosts: Option<String>,
    exclude_ports: Option<String>,
    #[serde(default)]
    discover: bool,
    discover_method: Option<DiscoverKind>,
    concurrency: Option<u16>,
    max_rate: Option<u32>,
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    syn: bool,
    #[serde(default)]
    no_tls: bool,
    #[serde(default)]
    no_os: bool,
    #[serde(default)]
    online: bool,
}

impl From<ScanRequest> for pipeline::ScanOptions {
    fn from(req: ScanRequest) -> Self {
        let defaults = pipeline::ScanOptions::default();
        pipeline::ScanOptions {
            target: req.target,
            ports: req.ports,
            udp_ports: req.udp_ports,
            exclude_hosts: req.exclude_hosts,
            exclude_ports: req.exclude_ports,
            discover: req.discover,
            discover_method: req.discover_method.unwrap_or(defaults.discover_method),
            syn: req.syn,
            concurrency: req.concurrency.unwrap_or(defaults.concurrency),
            max_rate: req.max_rate.unwrap_or(defaults.max_rate),
            connect_timeout_ms: req.connect_timeout_ms.unwrap_or(defaults.connect_timeout_ms),
            no_tls: req.no_tls,
            no_os: req.no_os,
            online: req.online,
            ..defaults
        }
    }
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_scan(Json(req): Json<ScanRequest>) -> Response {
    let opts: pipeline::ScanOptions = req.into();

    // Roda a varredura numa thread dedicada, com seu próprio runtime tokio de thread
    // única: assim só o `Result<Report, String>` final precisa ser Send (ele é: só tem
    // dados próprios), em vez de toda a cadeia de futures do motor de varredura — que o
    // axum, como qualquer handler, exigiria ser Send + 'static ponta a ponta. Essa
    // exigência esbarra num limite conhecido do verificador de tipos com os combinadores
    // de Stream usados em scanner.rs, então evitá-la aqui é mais simples que reescrever
    // o motor inteiro em torno dela.
    let outcome = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("não foi possível preparar a varredura: {e}"))?;
        rt.block_on(pipeline::execute(opts, |_| {}))
    })
    .await;

    match outcome {
        Ok(Ok(rep)) => match report::render_json(&rep) {
            Ok(json) => (StatusCode::OK, [("content-type", "application/json")], json).into_response(),
            Err(e) => error_response(e.to_string()),
        },
        Ok(Err(e)) => error_response(e),
        Err(e) => error_response(format!("a varredura travou inesperadamente: {e}")),
    }
}

fn error_response(message: String) -> Response {
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": message }))).into_response()
}

/// Sobe o servidor web e bloqueia até ele ser encerrado (Ctrl+C ou o processo morrer).
pub async fn serve(bind: &str) -> Result<(), String> {
    let is_loopback = bind.starts_with("127.") || bind.starts_with("[::1]") || bind.starts_with("localhost:");
    if !is_loopback {
        eprintln!(
            "{} a GUI está escutando em {bind}, fora de loopback: qualquer um que alcance essa \
             porta pode iniciar varreduras como root nesta máquina.",
            "AVISO:".yellow()
        );
    }

    let app = Router::new().route("/", get(index)).route("/api/scan", post(api_scan));
    let listener = TcpListener::bind(bind).await.map_err(|e| format!("não foi possível escutar em {bind}: {e}"))?;
    eprintln!("GUI disponível em http://{bind}");
    axum::serve(listener, app).await.map_err(|e| format!("servidor web falhou: {e}"))
}
