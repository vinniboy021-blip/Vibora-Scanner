// Linha de comando: interpreta os argumentos, coordena as etapas e entrega o relatório.
// Mensagens de progresso vão para stderr; em stdout sai somente o relatório, para que
// `vibora ... -f json | jq` funcione.

mod arp;
mod burp;
mod fingerprints;
#[cfg(feature = "gui")]
mod gui;
mod icmp;
mod intel;
mod msf;
mod pipeline;
mod probes;
mod report;
mod scanner;
mod synscan;
mod targets;
mod tls_probe;
mod vulndb;
mod zap;

use std::process::ExitCode;

use clap::{value_parser, CommandFactory, Parser, ValueEnum};
use clap_complete::Shell;
use colored::Colorize;

use scanner::DiscoverKind;

/// Scanner de rede: portas TCP/UDP, identificação de serviços, TLS e CVEs por versão.
///
/// Use somente contra alvos que você tem autorização para testar.
#[derive(Parser, Debug)]
#[command(
    version,
    about,
    after_help = "Exemplos:\n  \
        vibora 192.168.0.10\n  \
        vibora 192.168.0.0/24 --discover -p 22,80,443\n  \
        vibora @alvos.txt --udp-ports 53,123,161 -f html -o relatorio.html\n  \
        vibora exemplo.lab -p 1-1024 --max-rate 50 --online"
)]
struct Args {
    /// IP, hostname, CIDR, lista separada por vírgula ou @arquivo (um alvo por linha).
    /// Não é necessário com --gui, nem com --config se o arquivo já trouxer um alvo.
    target: Option<String>,

    /// Sobe uma interface web local para configurar e rodar varreduras pelo navegador,
    /// em vez de rodar uma varredura pela linha de comando
    #[cfg(feature = "gui")]
    #[arg(long)]
    gui: bool,

    /// Endereço:porta onde a GUI escuta. Fica em loopback por padrão de propósito: expor
    /// esta interface numa rede é dar a qualquer um ali o poder de iniciar varreduras
    /// como root a partir desta máquina.
    #[cfg(feature = "gui")]
    #[arg(long, default_value = "127.0.0.1:8787")]
    gui_bind: String,

    /// Lê as opções de varredura de um arquivo TOML (mesmos campos de `pipeline::ScanOptions`,
    /// em snake_case) em vez da linha de comando; as demais flags de varredura são ignoradas,
    /// exceto o alvo na posição (se dado, sobrepõe o do arquivo) e --format/--output/--gui.
    #[arg(long)]
    config: Option<String>,

    /// Imprime um script de autocompleção para o shell indicado e sai, sem rodar nada
    #[arg(long, value_enum)]
    completions: Option<Shell>,

    /// Portas TCP, ex.: "22,80,8000-8100" [padrão: portas comuns]
    #[arg(short, long)]
    ports: Option<String>,

    /// Portas UDP; 53, 123 e 161 têm probe próprio, as demais raramente respondem
    #[arg(long)]
    udp_ports: Option<String>,

    /// Alvos a não varrer, na mesma sintaxe de `target` (IP, CIDR, lista)
    #[arg(long)]
    exclude_hosts: Option<String>,

    /// Portas TCP a não varrer, mesmo se vierem de --ports (ex.: "445,3389")
    #[arg(long)]
    exclude_ports: Option<String>,

    /// Varre somente hosts ativos antes de olhar portas (requer root)
    #[arg(long)]
    discover: bool,

    /// Método de --discover. "ping" (ICMP) funciona através de roteadores, mas pode ser
    /// bloqueado por firewall. "arp" só funciona na mesma rede local (sem roteador pelo
    /// meio) mas é mais confiável nesse caso, por não depender de ICMP estar liberado.
    #[arg(long, value_enum, default_value_t = DiscoverKind::Ping)]
    discover_method: DiscoverKind,

    /// Limite de hosts por execução
    #[arg(long, default_value_t = 65536)]
    max_hosts: u32,

    /// Varredura SYN (meia-abertura) em vez de connect scan: mais rápida e discreta,
    /// mas sem banner/TLS/versão de serviço. Requer root/CAP_NET_RAW e só cobre IPv4.
    #[arg(long)]
    syn: bool,

    /// Mostra em stderr os bytes crus enviados/recebidos de cada probe, para depuração
    #[arg(short, long)]
    verbose: bool,

    /// Arquivo JSON com regras de CVE extras, no formato de fingerprints::CustomRule
    #[arg(long)]
    rules_file: Option<String>,

    /// Tentativas simultâneas
    #[arg(short, long, default_value_t = 200, value_parser = value_parser!(u16).range(1..))]
    concurrency: u16,

    /// Máximo de tentativas por segundo no total, até 1000 (0 = sem limite)
    #[arg(long, default_value_t = 0, value_parser = value_parser!(u32).range(0..=1000))]
    max_rate: u32,

    /// Espera pela conexão, em ms
    #[arg(long, default_value_t = 800)]
    connect_timeout: u64,

    /// Espera por cada resposta do serviço, em ms
    #[arg(long, default_value_t = 1500)]
    read_timeout: u64,

    /// Novas tentativas quando não há resposta
    #[arg(long, default_value_t = 1)]
    retries: u32,

    /// Não faz handshake TLS
    #[arg(long)]
    no_tls: bool,

    /// Não tenta adivinhar o SO por ping
    #[arg(long)]
    no_os: bool,

    /// Consulta CVEs no NVD (envia produto e versão, não o alvo; aceita NVD_API_KEY)
    #[arg(long)]
    online: bool,

    /// Endereço da API do NVD, para usar um espelho
    #[arg(long, default_value = vulndb::NVD_URL)]
    nvd_url: String,

    /// Consulta o Shodan sobre cada host encontrado (requer SHODAN_API_KEY no ambiente)
    #[arg(long)]
    shodan: bool,

    /// Consulta a reputação de cada host no VirusTotal (requer VIRUSTOTAL_API_KEY)
    #[arg(long)]
    virustotal: bool,

    /// Busca módulos do Metasploit para os serviços encontrados (requer METASPLOIT_URL,
    /// METASPLOIT_USER, METASPLOIT_PASS no ambiente). EXPERIMENTAL: não validado contra um
    /// msfrpcd real, veja src/msf.rs.
    #[arg(long)]
    metasploit: bool,

    /// Dispara uma varredura ativa do Burp contra cada porta HTTP/HTTPS encontrada (requer
    /// BURP_URL, BURP_API_KEY no ambiente). EXPERIMENTAL: não validado contra uma instância
    /// real, veja src/burp.rs.
    #[arg(long)]
    burp: bool,

    /// Dispara uma varredura ativa do OWASP ZAP contra cada porta HTTP/HTTPS encontrada
    /// (requer ZAP_URL, ZAP_API_KEY no ambiente). Validado ao vivo contra um ZAP real,
    /// veja src/zap.rs e lab/.
    #[arg(long)]
    zap: bool,

    /// Formato do relatório
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Salva o relatório em arquivo em vez de imprimir
    #[arg(short, long)]
    output: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Format {
    Text,
    Json,
    Markdown,
    Html,
}

/// Monta as opções de varredura a partir dos argumentos de linha de comando.
fn options_from_args(args: &Args) -> Result<pipeline::ScanOptions, String> {
    Ok(pipeline::ScanOptions {
        target: args
            .target
            .clone()
            .ok_or("informe um alvo, ou use --gui para a interface web")?,
        ports: args.ports.clone(),
        udp_ports: args.udp_ports.clone(),
        exclude_hosts: args.exclude_hosts.clone(),
        exclude_ports: args.exclude_ports.clone(),
        discover: args.discover,
        discover_method: args.discover_method,
        max_hosts: args.max_hosts,
        syn: args.syn,
        rules_file: args.rules_file.clone(),
        concurrency: args.concurrency,
        max_rate: args.max_rate,
        connect_timeout_ms: args.connect_timeout,
        read_timeout_ms: args.read_timeout,
        retries: args.retries,
        no_tls: args.no_tls,
        no_os: args.no_os,
        online: args.online,
        nvd_url: args.nvd_url.clone(),
        shodan: args.shodan,
        virustotal: args.virustotal,
        metasploit: args.metasploit,
        burp: args.burp,
        zap: args.zap,
    })
}

/// Carrega `--config`: o arquivo fornece tudo, exceto o alvo, que o argumento posicional
/// pode sobrepor quando dado.
fn options_from_config(
    path: &str,
    target_override: Option<String>,
) -> Result<pipeline::ScanOptions, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("não foi possível ler '{path}': {e}"))?;
    let partial: pipeline::PartialScanOptions =
        toml::from_str(&text).map_err(|e| format!("'{path}' não é um TOML válido: {e}"))?;
    partial.into_options(target_override)
}

/// Executa uma varredura pela linha de comando e imprime/salva o relatório renderizado.
async fn run(args: Args) -> Result<(), String> {
    probes::set_verbose(args.verbose);
    let format = args.format;
    let output = args.output.clone();
    let opts = match &args.config {
        Some(path) => options_from_config(path, args.target.clone())?,
        None => options_from_args(&args)?,
    };

    let report = pipeline::execute(opts, |msg| eprintln!("{msg}")).await?;

    if output.is_some() {
        colored::control::set_override(false); // sem códigos de cor dentro do arquivo
    }
    let rendered = match format {
        Format::Text => report::render_text(&report),
        Format::Json => report::render_json(&report).map_err(|e| e.to_string())?,
        Format::Markdown => report::render_markdown(&report),
        Format::Html => report::render_html(&report),
    };
    match &output {
        Some(path) => {
            std::fs::write(path, rendered)
                .map_err(|e| format!("não foi possível salvar '{path}': {e}"))?;
            eprintln!("Relatório salvo em {path}");
        }
        None => println!("{rendered}"),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(shell) = args.completions {
        clap_complete::generate(
            shell,
            &mut Args::command(),
            "vibora",
            &mut std::io::stdout(),
        );
        return ExitCode::SUCCESS;
    }

    eprintln!(
        "{}",
        "Use somente contra alvos que você tem autorização para testar.".yellow()
    );

    #[cfg(feature = "gui")]
    if args.gui {
        if let Err(e) = gui::serve(&args.gui_bind).await {
            eprintln!("{} {e}", "Erro:".red());
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{} {e}", "Erro:".red());
            ExitCode::FAILURE
        }
    }
}
