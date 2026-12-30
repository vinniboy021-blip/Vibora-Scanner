// Cliente mínimo do RPC do Metasploit (msfrpcd), para buscar módulos de exploit que casem
// com um produto/versão já identificado pelo Víbora.
//
// ATUALIZAÇÃO: validado ao vivo contra um `msfrpcd` real (imagem
// `metasploitframework/metasploit-framework`, veja `lab/docker-compose.yml`), login e
// `module.search` funcionando ponta a ponta, inclusive achando o módulo
// `exploit/unix/ftp/vsftpd_234_backdoor` para um vsftpd 2.3.x/3.x de teste. Esse teste ao
// vivo pegou um bug real que a validação só por documentação/round-trip não tinha visto: o
// `msfrpcd` codifica texto (chaves e valores) como MessagePack "bin" (formato cru legado),
// não como "str" — corrigido em `as_text()`/`map_get()` abaixo, com teste de regressão.
// Ainda assim, trate como experimental: foi validado contra uma versão/imagem específica,
// não contra "o protocolo" em geral — outra versão do `msfrpcd` pode se comportar diferente.

use std::time::Duration;

use rmpv::Value;
use tokio::sync::Mutex;

fn short_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "tempo esgotado".to_string()
    } else if e.is_connect() {
        "falha de conexão".to_string()
    } else {
        e.to_string()
    }
}

/// Um módulo de exploit que o Metasploit relatou como compatível com a busca.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Default)]
pub struct MsfExploit {
    pub fullname: String,
    pub rank: Option<String>,
    pub disclosure_date: Option<String>,
}

pub struct MsfClient {
    http: reqwest::Client,
    /// URL completa do endpoint RPC, ex. "https://127.0.0.1:55553/api/".
    url: String,
    user: String,
    pass: String,
    token: Mutex<Option<String>>,
}

impl MsfClient {
    /// `insecure_tls`: o `msfrpcd` usa certificado autoassinado por padrão, então aceitar
    /// isso é o comportamento padrão de praticamente todo cliente RPC do Metasploit — mas
    /// fica explícito aqui porque desliga uma proteção real do TLS.
    pub fn new(
        url: String,
        user: String,
        pass: String,
        insecure_tls: bool,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .danger_accept_invalid_certs(insecure_tls)
            .build()
            .map_err(|e| short_error(&e))?;
        Ok(MsfClient {
            http,
            url,
            user,
            pass,
            token: Mutex::new(None),
        })
    }

    /// Envia uma chamada RPC: `[método, ...args]`, codificada como array MessagePack
    /// posicional (não um mapa), conforme o protocolo.
    async fn call_raw(&self, args: Vec<Value>) -> Result<Value, String> {
        let body = rmp_serde::to_vec(&Value::Array(args))
            .map_err(|e| format!("falha ao codificar a requisição: {e}"))?;
        let response = self
            .http
            .post(&self.url)
            .header("Content-Type", "binary/message-pack")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("falha ao acessar o Metasploit RPC: {}", short_error(&e)))?;
        if !response.status().is_success() {
            return Err(format!("Metasploit RPC respondeu {}", response.status()));
        }
        let bytes = response.bytes().await.map_err(|e| short_error(&e))?;
        rmpv::decode::read_value(&mut &bytes[..])
            .map_err(|e| format!("resposta MessagePack inválida: {e}"))
    }

    /// O `msfrpcd` real codifica texto como MessagePack "bin" (formato cru legado), não
    /// como "str" — `Value::as_str()` sozinho não enxerga isso. Aceita os dois formatos.
    fn as_text(value: &Value) -> Option<&str> {
        match value {
            Value::String(s) => s.as_str(),
            Value::Binary(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    fn map_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
        value
            .as_map()?
            .iter()
            .find(|(k, _)| Self::as_text(k) == Some(key))
            .map(|(_, v)| v)
    }

    /// Faz login se ainda não tiver um token válido (não há renovação automática: se o
    /// token expirar no meio de uma varredura longa, a próxima chamada falhará com o erro
    /// que o RPC devolver, e quem usa este cliente verá isso na mensagem de erro).
    async fn ensure_token(&self) -> Result<String, String> {
        if let Some(t) = self.token.lock().await.clone() {
            return Ok(t);
        }
        let reply = self
            .call_raw(vec![
                Value::from("auth.login"),
                Value::from(self.user.as_str()),
                Value::from(self.pass.as_str()),
            ])
            .await?;
        if let Some(Value::Boolean(true)) = Self::map_get(&reply, "error") {
            let msg = Self::map_get(&reply, "error_message")
                .and_then(Self::as_text)
                .unwrap_or("login recusado");
            return Err(format!("login no Metasploit RPC falhou: {msg}"));
        }
        let token = Self::map_get(&reply, "token")
            .and_then(Self::as_text)
            .ok_or("resposta de login sem token")?
            .to_string();
        *self.token.lock().await = Some(token.clone());
        Ok(token)
    }

    /// `module.search`: busca módulos (de qualquer tipo) cujo nome/descrição batam com
    /// `query` — normalmente o nome do produto identificado (ex. "vsftpd", "Apache").
    pub async fn search(&self, query: &str) -> Result<Vec<MsfExploit>, String> {
        let token = self.ensure_token().await?;
        let reply = self
            .call_raw(vec![
                Value::from("module.search"),
                Value::from(token),
                Value::from(query),
            ])
            .await?;
        if let Some(Value::Boolean(true)) = Self::map_get(&reply, "error") {
            let msg = Self::map_get(&reply, "error_message")
                .and_then(Self::as_text)
                .unwrap_or("busca recusada");
            return Err(format!("module.search falhou: {msg}"));
        }
        parse_search_results(&reply)
    }
}

fn parse_search_results(value: &Value) -> Result<Vec<MsfExploit>, String> {
    let entries = value
        .as_array()
        .ok_or("resposta de module.search não é uma lista")?;
    let mut out = Vec::new();
    for entry in entries {
        let get = |k: &str| {
            MsfClient::map_get(entry, k)
                .and_then(MsfClient::as_text)
                .map(str::to_string)
        };
        if let Some(fullname) = get("fullname") {
            out.push(MsfExploit {
                fullname,
                rank: get("rank"),
                disclosure_date: get("disclosure_date"),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regressão: um `msfrpcd` real (testado ao vivo contra o laboratório em `lab/`)
    /// codifica chaves e valores de texto como MessagePack "bin" (formato cru legado), não
    /// como "str" — as fixtures acima, escritas à mão com `Value::from("...")`, geram "str"
    /// e por isso não pegaram esse caso sozinhas.
    #[test]
    fn le_texto_codificado_como_bin_nao_so_como_str() {
        let reply = Value::Map(vec![(
            Value::Binary(b"token".to_vec()),
            Value::Binary(b"TEMPabc123".to_vec()),
        )]);
        assert_eq!(
            MsfClient::map_get(&reply, "token").and_then(MsfClient::as_text),
            Some("TEMPabc123")
        );
    }

    /// Garante que nosso próprio parser lê o formato de resposta que esperamos do
    /// `module.search` (lista de mapas com fullname/rank/disclosure_date) — não é uma
    /// resposta capturada de um `msfrpcd` real, é construída à mão a partir da
    /// especificação, então valida só a nossa decodificação, não o protocolo de verdade.
    #[test]
    fn interpreta_resposta_de_module_search() {
        let response = Value::Array(vec![Value::Map(vec![
            (
                Value::from("fullname"),
                Value::from("exploit/unix/ftp/vsftpd_234_backdoor"),
            ),
            (Value::from("rank"), Value::from("excellent")),
            (Value::from("disclosure_date"), Value::from("2011-07-03")),
        ])]);
        let out = parse_search_results(&response).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].fullname, "exploit/unix/ftp/vsftpd_234_backdoor");
        assert_eq!(out[0].rank.as_deref(), Some("excellent"));
    }

    #[test]
    fn entrada_sem_fullname_e_ignorada_sem_panico() {
        let response = Value::Array(vec![Value::Map(vec![(
            Value::from("rank"),
            Value::from("good"),
        )])]);
        assert_eq!(parse_search_results(&response).unwrap(), Vec::new());
    }

    #[test]
    fn resposta_que_nao_e_lista_e_erro() {
        assert!(parse_search_results(&Value::Nil).is_err());
    }

    /// Round-trip: o que `call_raw` monta para `auth.login` é um array MessagePack
    /// posicional, e uma resposta de erro típica é decodificada corretamente.
    #[test]
    fn requisicao_de_login_codifica_como_array_posicional() {
        let req = Value::Array(vec![
            Value::from("auth.login"),
            Value::from("msf"),
            Value::from("senha"),
        ]);
        let bytes = rmp_serde::to_vec(&req).unwrap();
        let decoded = rmpv::decode::read_value(&mut &bytes[..]).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn resposta_de_erro_de_login_e_detectada() {
        let response = Value::Map(vec![
            (Value::from("error"), Value::from(true)),
            (Value::from("error_message"), Value::from("Login Failed")),
        ]);
        let bytes = rmp_serde::to_vec(&response).unwrap();
        let decoded = rmpv::decode::read_value(&mut &bytes[..]).unwrap();
        assert_eq!(
            MsfClient::map_get(&decoded, "error_message").and_then(|v| v.as_str()),
            Some("Login Failed")
        );
    }
}
