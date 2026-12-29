// Varredura SYN (meia-abertura): envia o SYN e decide pela resposta (SYN-ACK = aberta,
// RST = fechada), sem completar o handshake — mais rápida e deixa menos rastro no serviço
// do que o connect scan. Exige socket raw (root/CAP_NET_RAW) e só cobre IPv4.
//
// Diferente do connect scan, aqui não há conexão de verdade: não dá para capturar banner,
// negociar TLS nem conversar com o protocolo. Por isso --syn substitui só a DETECÇÃO de
// porta aberta; quem quiser identificar serviço/versão usa o scan padrão (sem --syn).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::sync::oneshot;
use tokio::time::timeout;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SynResult {
    Open,
    Closed,
}

type Pending = Arc<Mutex<HashMap<(Ipv4Addr, u16, u16), oneshot::Sender<SynResult>>>>;

/// Descobre o IP local que o kernel usaria para falar com `target`, sem enviar nada
/// (UDP connect() só consulta a tabela de rotas).
fn local_ipv4_for(target: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    probe.connect((target, 1))?;
    match probe.local_addr()?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(io::Error::other("endereço local não é IPv4")),
    }
}

/// Soma de verificação de 16 bits (RFC 1071), usada por IP e TCP.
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

/// Monta um pacote IPv4 com um segmento TCP SYN dentro, pronto para um socket IP_HDRINCL.
fn build_syn(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 5 << 4; // data offset: 5 palavras de 32 bits (20 bytes), sem opções
    tcp[13] = 0x02; // flag SYN
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes()); // janela

    // Pseudo-cabeçalho TCP (RFC 793 §3.1): participa só do cálculo do checksum.
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]); // zero, protocolo TCP
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    tcp[16..18].copy_from_slice(&checksum(&pseudo).to_be_bytes());

    let mut ip = vec![0u8; 20];
    ip[0] = 0x45; // IPv4, cabeçalho de 5 palavras
    ip[2..4].copy_from_slice(&(20 + tcp.len() as u16).to_be_bytes());
    ip[8] = 64; // TTL
    ip[9] = 6; // protocolo TCP
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip.extend_from_slice(&tcp);
    ip
}

/// Lê o cabeçalho de um pacote IPv4+TCP recebido e diz se é a resposta a uma de nossas
/// sondas (identificada por src/dst invertidos e pela porta de origem que escolhemos).
fn parse_reply(packet: &[u8]) -> Option<(Ipv4Addr, u16, u16, bool, bool)> {
    let ihl = usize::from(packet.first()? & 0x0f) * 4;
    let src_bytes: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let src = Ipv4Addr::from(src_bytes);
    let tcp = packet.get(ihl..ihl + 20)?;
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    Some((
        src,
        src_port,
        dst_port,
        flags & 0x12 == 0x12,
        flags & 0x04 != 0,
    )) // (syn+ack, rst)
}

/// Varredor SYN: um socket de envio (IP_HDRINCL) e um de recepção, compartilhados por
/// toda a varredura. A thread leitora roda fora do runtime assíncrono porque recv() bloqueia.
pub struct SynScanner {
    send_sock: Socket,
    local_ip: Ipv4Addr,
    next_port: AtomicU16,
    pending: Pending,
}

impl SynScanner {
    /// Cria o varredor. Falha com "Operation not permitted" sem root/CAP_NET_RAW.
    pub fn new() -> io::Result<Self> {
        let send_sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
        send_sock.set_header_included_v4(true)?;
        let local_ip = local_ipv4_for(Ipv4Addr::new(1, 1, 1, 1)).unwrap_or(Ipv4Addr::UNSPECIFIED);

        let recv_sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
        recv_sock.set_read_timeout(Some(Duration::from_millis(200)))?;

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        spawn_reader(recv_sock, pending.clone());

        Ok(SynScanner {
            send_sock,
            local_ip,
            next_port: AtomicU16::new(40000),
            pending,
        })
    }

    /// Envia o SYN e espera a resposta até `wait` expirar (nesse caso, considera filtrada/fechada).
    pub async fn probe(&self, target: Ipv4Addr, port: u16, wait: Duration) -> SynResult {
        // Cada sonda usa uma porta de origem própria para casar a resposta sem ambiguidade,
        // mesmo com muitas sondas concorrentes para o mesmo alvo.
        let src_port = 40000 + self.next_port.fetch_add(1, Ordering::Relaxed) % 20000;
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap()
            .insert((target, port, src_port), tx);

        let packet = build_syn(self.local_ip, target, src_port, port, 0x1234_5678);
        let dst = SockAddr::from(SocketAddr::from((target, 0)));
        let _ = self.send_sock.send_to(&packet, &dst);

        let result = timeout(wait, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(SynResult::Closed);
        self.pending
            .lock()
            .unwrap()
            .remove(&(target, port, src_port));
        result
    }
}

/// Laço de leitura: roda em uma thread dedicada (não numa task do tokio) porque faz
/// chamadas bloqueantes de rede; entrega cada resposta casada ao oneshot correspondente.
fn spawn_reader(sock: Socket, pending: Pending) {
    std::thread::spawn(move || {
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 65535];
        loop {
            let Ok(n) = sock.recv(&mut buf) else { continue }; // timeout de leitura: só repete
                                                               // SAFETY: recv() garante que os primeiros `n` bytes foram escritos.
            let packet: Vec<u8> = buf[..n]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect();
            let Some((src, src_port, dst_port, syn_ack, rst)) = parse_reply(&packet) else {
                continue;
            };
            if !syn_ack && !rst {
                continue; // outro tipo de segmento (ex.: ACK de uma conexão nossa de verdade)
            }
            if let Some(tx) = pending.lock().unwrap().remove(&(src, src_port, dst_port)) {
                let _ = tx.send(if syn_ack {
                    SynResult::Open
                } else {
                    SynResult::Closed
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacote_syn_tem_ihl_tamanho_e_checksums_corretos() {
        let pkt = build_syn(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            40000,
            80,
            1,
        );
        assert_eq!(pkt.len(), 40);
        assert_eq!(checksum(&pkt[0..20]), 0); // checksum do IP sobre o próprio cabeçalho dá 0
        assert_eq!(pkt[9], 6); // protocolo TCP
        assert_eq!(&pkt[20..22], &40000u16.to_be_bytes()); // porta de origem
        assert_eq!(&pkt[22..24], &80u16.to_be_bytes()); // porta de destino
        assert_eq!(pkt[33], 0x02); // flag SYN
    }

    #[test]
    fn interpreta_syn_ack_e_rst() {
        let pkt = build_syn(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            80,
            40000,
            1,
        );
        let mut syn_ack = pkt.clone();
        syn_ack[33] = 0x12; // SYN+ACK
        assert_eq!(
            parse_reply(&syn_ack),
            Some((Ipv4Addr::new(10, 0, 0, 2), 80, 40000, true, false))
        );
        let mut rst = pkt.clone();
        rst[33] = 0x04;
        assert_eq!(parse_reply(&rst).map(|r| (r.3, r.4)), Some((false, true)));
    }

    #[test]
    fn pacote_truncado_nao_causa_panico() {
        for len in 0..20 {
            assert_eq!(parse_reply(&vec![0x45u8; len]), None);
        }
    }
}
