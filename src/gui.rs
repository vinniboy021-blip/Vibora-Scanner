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

use crate::{pipeline, report};

const INDEX_HTML: &str = include_str!("gui/index.html");

/// Corpo aceito por `POST /api/scan`: as mesmas opções de `pipeline::PartialScanOptions`,
/// mais um `format` opcional — ausente (ou "json") devolve o relatório para a tabela da
/// página; "html"/"markdown"/"text" devolvem o arquivo pronto para download.
#[derive(Deserialize)]
struct ScanRequest {
    #[serde(flatten)]
    options: pipeline::PartialScanOptions,
    format: Option<String>,
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_scan(Json(req): Json<ScanRequest>) -> Response {
    let opts = match req.options.into_options(None) {
        Ok(o) => o,
        Err(e) => return error_response(e),
    };
    let format = req.format.unwrap_or_default();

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

    let rep = match outcome {
        Ok(Ok(rep)) => rep,
        Ok(Err(e)) => return error_response(e),
        Err(e) => return error_response(format!("a varredura travou inesperadamente: {e}")),
    };

    match format.as_str() {
        "" | "json" => match report::render_json(&rep) {
            Ok(json) => {
                (StatusCode::OK, [("content-type", "application/json")], json).into_response()
            }
            Err(e) => error_response(e.to_string()),
        },
        "html" => download(
            report::render_html(&rep),
            "text/html; charset=utf-8",
            "relatorio.html",
        ),
        "markdown" => download(
            report::render_markdown(&rep),
            "text/markdown; charset=utf-8",
            "relatorio.md",
        ),
        "text" => download(
            report::render_text(&rep),
            "text/plain; charset=utf-8",
            "relatorio.txt",
        ),
        other => error_response(format!("formato desconhecido: '{other}'")),
    }
}

fn download(body: String, content_type: &'static str, filename: &'static str) -> Response {
    axum::response::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", content_type)
        .header(
            "content-disposition",
            format!("attachment; filename=\"{filename}\""),
        )
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn error_response(message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

/// Sobe o servidor web e bloqueia até ele ser encerrado (Ctrl+C ou o processo morrer).
pub async fn serve(bind: &str) -> Result<(), String> {
    let is_loopback =
        bind.starts_with("127.") || bind.starts_with("[::1]") || bind.starts_with("localhost:");
    if !is_loopback {
        eprintln!(
            "{} a GUI está escutando em {bind}, fora de loopback: qualquer um que alcance essa \
             porta pode iniciar varreduras como root nesta máquina.",
            "AVISO:".yellow()
        );
    }

    let app = Router::new()
        .route("/", get(index))
        .route("/api/scan", post(api_scan));
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("não foi possível escutar em {bind}: {e}"))?;
    eprintln!("GUI disponível em http://{bind}");
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("servidor web falhou: {e}"))
}
