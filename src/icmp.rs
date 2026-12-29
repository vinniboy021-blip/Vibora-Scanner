// Ping ICMP (somente IPv4). Serve para descobrir hosts ativos e para ler o TTL da
// RESPOSTA do alvo, que dá um indício do sistema operacional. Exige root/CAP_NET_RAW.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

/// Soma de verificação de 16 bits usada pelo ICMP (RFC 1071).
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Se o pacote IPv4 for a resposta ao nosso echo `id`, devolve o TTL do cabeçalho IP.
fn reply_ttl(packet: &[u8], id: u16) -> Option<u8> {
    let header_len = usize::from(packet.first()? & 0x0f) * 4;
    let icmp = packet.get(header_len..header_len + 8)?;
    // Tipo 0 = echo reply. Em loopback o socket raw também vê o nosso pedido (tipo 8).
    (icmp[0] == 0 && icmp[4..6] == id.to_be_bytes()).then(|| packet[8])
}

/// Versão bloqueante do ping, executada fora do runtime assíncrono.
fn ping_blocking(ip: Ipv4Addr, wait: Duration) -> io::Result<Option<u8>> {
    static NEXT_ID: AtomicU16 = AtomicU16::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed) ^ std::process::id() as u16;

    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    // connect() faz o kernel entregar só pacotes vindos deste alvo.
    socket.connect(&SocketAddr::from((ip, 0)).into())?;

    let mut request = [8, 0, 0, 0, 0, 0, 0, 1]; // tipo 8 = echo request, sequência 1
    request[4..6].copy_from_slice(&id.to_be_bytes());
    let sum = checksum(&request);
    request[2..4].copy_from_slice(&sum.to_be_bytes());
    socket.send(&request)?;

    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(left))?;
        let mut buf = [MaybeUninit::<u8>::uninit(); 1500];
        let received = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(_) => return Ok(None), // tempo esgotado ou host inalcançável
        };
        // SAFETY: recv() garante que os primeiros `received` bytes foram escritos.
        let packet: Vec<u8> = buf[..received]
            .iter()
            .map(|b| unsafe { b.assume_init() })
            .collect();
        if let Some(ttl) = reply_ttl(&packet, id) {
            return Ok(Some(ttl));
        }
    }
}

/// Envia um ping e devolve o TTL da resposta. Ok(None) = sem resposta (o host pode estar
/// ativo e bloquear ICMP). Err = não foi possível nem tentar (ex.: sem privilégio).
pub async fn ping(ip: IpAddr, wait: Duration) -> io::Result<Option<u8>> {
    let IpAddr::V4(ip) = ip else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ping só implementado para IPv4",
        ));
    };
    match tokio::task::spawn_blocking(move || ping_blocking(ip, wait)).await {
        Ok(Err(e)) if e.kind() != io::ErrorKind::PermissionDenied => Ok(None), // ex.: sem rota
        Ok(result) => result,
        Err(e) => Err(io::Error::other(e)),
    }
}

/// Palpite de SO. Cada roteador decrementa o TTL, então o valor inicial provável é o
/// menor padrão (64, 128, 255) que não seja inferior ao observado.
pub fn guess_os(ttl: u8) -> String {
    let (initial, family) = match ttl {
        0..=64 => (64u8, "Linux/BSD/macOS"),
        65..=128 => (128, "Windows"),
        _ => (255, "equipamento de rede ou Unix antigo"),
    };
    format!(
        "{family}? (indício fraco: TTL {ttl}, ~{} salto(s))",
        initial - ttl
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Monta um pacote IPv4 mínimo com um ICMP dentro.
    fn packet(ttl: u8, icmp_type: u8, id: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45; // IPv4, cabeçalho de 5 palavras (20 bytes)
        p[8] = ttl;
        p[20] = icmp_type;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p
    }

    #[test]
    fn le_o_ttl_apenas_da_nossa_resposta() {
        assert_eq!(reply_ttl(&packet(117, 0, 7), 7), Some(117));
        assert_eq!(reply_ttl(&packet(117, 8, 7), 7), None); // nosso próprio pedido
        assert_eq!(reply_ttl(&packet(117, 0, 9), 7), None); // resposta a outro ping
        assert_eq!(reply_ttl(&[0x45], 7), None); // truncado
    }

    #[test]
    fn familia_pelo_ttl() {
        assert!(guess_os(57).contains("Linux"));
        assert!(guess_os(117).contains("Windows"));
        assert!(guess_os(250).contains("rede"));
    }
}
