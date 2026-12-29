// Descoberta de hosts por ARP: só funciona no mesmo segmento L2 (a mesma rede física/
// virtual do scanner), ao contrário do ping, que atravessa roteadores. Em compensação é
// mais confiável nesse cenário, porque não depende de ICMP estar liberado. Linux apenas
// (usa AF_PACKET) e exige root/CAP_NET_RAW, como o SYN scan.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

const ETH_P_ARP: u16 = 0x0806;
const ARPOP_REQUEST: u16 = 1;
const ARPOP_REPLY: u16 = 2;

/// Interface e IP local que o kernel usaria para alcançar `target`, lidos de
/// `ip route get` (mais simples e confiável aqui do que reimplementar a consulta
/// à tabela de rotas via netlink).
///
/// Caso especial: se `target` for um endereço do PRÓPRIO scanner, a rota do kernel
/// aponta para a interface de loopback ("dev lo"), que não serve para ARP — nesse
/// caso descobrimos a interface de verdade pela configuração de endereços (`ip addr`).
fn route_info(target: Ipv4Addr) -> io::Result<(String, Ipv4Addr)> {
    let output = std::process::Command::new("ip")
        .args(["-o", "route", "get", &target.to_string()])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "`ip route get` falhou (host inalcançável ou sem rota)",
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if text.trim_start().starts_with("local ") {
        let iface = interface_owning(target)?;
        return Ok((iface, target));
    }
    let field = |name: &str| {
        text.split(name)
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
    };
    let dev = field("dev ").ok_or_else(|| io::Error::other("interface não encontrada na rota"))?;
    let src = field("src ")
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| io::Error::other("IP de origem não encontrado na rota"))?;
    Ok((dev.to_string(), src))
}

/// Encontra a interface (que não seja "lo") configurada com o endereço `ip`, lendo
/// `ip -o -4 addr show`. Usado só quando `ip` é um endereço do próprio scanner.
fn interface_owning(ip: Ipv4Addr) -> io::Result<String> {
    let output = std::process::Command::new("ip")
        .args(["-o", "-4", "addr", "show"])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let target = ip.to_string();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(&iface) = tokens.get(1) else {
            continue;
        };
        let Some(inet_pos) = tokens.iter().position(|t| *t == "inet") else {
            continue;
        };
        let Some(&cidr) = tokens.get(inet_pos + 1) else {
            continue;
        };
        if iface != "lo" && cidr.split('/').next() == Some(target.as_str()) {
            return Ok(iface.to_string());
        }
    }
    Err(io::Error::other(format!(
        "nenhuma interface (fora lo) tem o endereço {ip}"
    )))
}

fn if_index(name: &str) -> io::Result<i32> {
    let c_name = CString::new(name).map_err(|_| io::Error::other("nome de interface inválido"))?;
    match unsafe { libc::if_nametoindex(c_name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        idx => Ok(idx as i32),
    }
}

fn if_mac(name: &str) -> io::Result<[u8; 6]> {
    let content = std::fs::read_to_string(format!("/sys/class/net/{name}/address"))?;
    let parsed: Result<Vec<u8>, _> = content
        .trim()
        .split(':')
        .map(|h| u8::from_str_radix(h, 16))
        .collect();
    parsed
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| io::Error::other("endereço MAC inválido"))
}

type Pending = Arc<Mutex<HashMap<Ipv4Addr, oneshot::Sender<()>>>>;

/// Varredor ARP: um socket AF_PACKET só, compartilhado por toda a descoberta, com uma
/// única thread lendo as respostas (como em `synscan.rs`) para que múltiplas sondas
/// concorrentes não "roubem" via recv() a resposta destinada a outra, já que todas
/// compartilham o mesmo socket.
pub struct ArpScanner {
    fd: RawFd,
    ifindex: i32,
    local_mac: [u8; 6],
    local_ip: Ipv4Addr,
    pending: Pending,
}

// SAFETY: o fd é só um inteiro; todo acesso ao socket em si acontece via syscalls que não
// guardam estado compartilhado mutável fora do próprio kernel.
unsafe impl Send for ArpScanner {}
unsafe impl Sync for ArpScanner {}

impl ArpScanner {
    /// Cria o varredor, descobrindo a interface e o IP local a partir da rota até
    /// `sample_target` (em uma varredura de /24, qualquer IP da faixa serve de amostra,
    /// já que se espera que todos os alvos estejam na mesma interface local).
    pub fn new(sample_target: Ipv4Addr) -> io::Result<Self> {
        let (iface, local_ip) = route_info(sample_target)?;
        let ifindex = if_index(&iface)?;
        let local_mac = if_mac(&iface)?;

        // SOCK_RAW em AF_PACKET: vemos quadros Ethernet crus, filtrados por protocolo ARP.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                i32::from(ETH_P_ARP.to_be()),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = ETH_P_ARP.to_be();
        addr.sll_ifindex = ifindex;
        let bound = unsafe {
            libc::bind(
                fd,
                std::ptr::addr_of!(addr).cast(),
                mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if bound < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::addr_of!(timeout).cast(),
                mem::size_of::<libc::timeval>() as u32,
            );
        }
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        spawn_reader(fd, Arc::clone(&pending));
        Ok(ArpScanner {
            fd,
            ifindex,
            local_mac,
            local_ip,
            pending,
        })
    }

    /// Envia a solicitação ARP e espera a resposta até `wait` expirar.
    pub async fn probe(&self, target: Ipv4Addr, wait: Duration) -> bool {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(target, tx);
        send_request(self.fd, self.ifindex, self.local_mac, self.local_ip, target);
        let result = tokio::time::timeout(wait, rx)
            .await
            .is_ok_and(|r| r.is_ok());
        self.pending.lock().unwrap().remove(&target);
        result
    }
}

impl Drop for ArpScanner {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// Thread dedicada (não uma task do tokio, já que o `recv` bloqueante não tem
/// equivalente assíncrono aqui) que lê todo quadro ARP chegando no socket compartilhado
/// e, quando é uma resposta de um alvo com sonda pendente, acorda o `oneshot` certo.
fn spawn_reader(fd: RawFd, pending: Pending) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 128];
        loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                    continue; // timeout de leitura (SO_RCVTIMEO): sem dado agora, tenta de novo
                }
                break; // socket fechado (ArpScanner::drop): encerra a thread
            }
            #[allow(clippy::cast_sign_loss)]
            if let Some(sender) = reply_sender(&buf[..n as usize], &pending) {
                let _ = sender.send(());
            }
        }
    });
}

/// Se o quadro é uma resposta ARP válida de um IP com sonda pendente, remove e devolve
/// o `oneshot` daquele IP (removê-lo aqui evita corrida com `probe()` limpando o mapa).
fn reply_sender(frame: &[u8], pending: &Pending) -> Option<oneshot::Sender<()>> {
    let sender_ip = parse_reply_sender(frame)?;
    pending.lock().unwrap().remove(&sender_ip)
}

/// Monta o quadro Ethernet + ARP de uma solicitação "quem tem `target`?".
fn build_request(local_mac: [u8; 6], local_ip: Ipv4Addr, target: Ipv4Addr) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].fill(0xff); // destino: broadcast
    frame[6..12].copy_from_slice(&local_mac);
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
    frame[18] = 6; // hlen
    frame[19] = 4; // plen
    frame[20..22].copy_from_slice(&ARPOP_REQUEST.to_be_bytes());
    frame[22..28].copy_from_slice(&local_mac);
    frame[28..32].copy_from_slice(&local_ip.octets());
    // frame[32..38] (MAC do alvo) fica zerado: é exatamente o que estamos perguntando.
    frame[38..42].copy_from_slice(&target.octets());
    frame
}

/// Lê um quadro recebido e, se for uma resposta ARP válida, devolve o IP de quem respondeu.
fn parse_reply_sender(frame: &[u8]) -> Option<Ipv4Addr> {
    let eth_type = frame.get(12..14)?;
    if u16::from_be_bytes([eth_type[0], eth_type[1]]) != ETH_P_ARP {
        return None;
    }
    let op = frame.get(20..22)?;
    if u16::from_be_bytes([op[0], op[1]]) != ARPOP_REPLY {
        return None;
    }
    let sender_ip = frame.get(28..32)?;
    Some(Ipv4Addr::new(
        sender_ip[0],
        sender_ip[1],
        sender_ip[2],
        sender_ip[3],
    ))
}

/// Envia a solicitação ARP pelo socket compartilhado; não bloqueia esperando resposta
/// (quem faz isso é a thread leitora, via `spawn_reader`/`reply_sender`).
fn send_request(fd: RawFd, ifindex: i32, local_mac: [u8; 6], local_ip: Ipv4Addr, target: Ipv4Addr) {
    let frame = build_request(local_mac, local_ip, target);
    let mut dest: libc::sockaddr_ll = unsafe { mem::zeroed() };
    dest.sll_family = libc::AF_PACKET as u16;
    dest.sll_ifindex = ifindex;
    dest.sll_halen = 6;
    dest.sll_addr[..6].copy_from_slice(&[0xff; 6]);
    unsafe {
        libc::sendto(
            fd,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            std::ptr::addr_of!(dest).cast(),
            mem::size_of::<libc::sockaddr_ll>() as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pedido_tem_campos_esperados() {
        let f = build_request(
            [0x02, 0, 0, 0, 0, 1],
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert_eq!(&f[0..6], [0xff; 6]);
        assert_eq!(&f[20..22], &1u16.to_be_bytes());
        assert_eq!(&f[28..32], &[10, 0, 0, 1]);
        assert_eq!(&f[38..42], &[10, 0, 0, 2]);
    }

    #[test]
    fn reconhece_resposta_e_extrai_o_ip_de_quem_respondeu() {
        let mut reply = build_request(
            [0, 0, 0, 0, 0, 2],
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        reply[20..22].copy_from_slice(&ARPOP_REPLY.to_be_bytes());
        // Nessa resposta, quem "tem" o IP é o remetente (sender), não o campo alvo.
        assert_eq!(parse_reply_sender(&reply), Some(Ipv4Addr::new(10, 0, 0, 2)));
        let mut request = reply;
        request[20..22].copy_from_slice(&ARPOP_REQUEST.to_be_bytes());
        assert_eq!(parse_reply_sender(&request), None); // é pedido, não resposta
    }

    #[test]
    fn quadro_truncado_nao_causa_panico() {
        for len in 0..30 {
            assert_eq!(parse_reply_sender(&vec![0u8; len]), None);
        }
    }
}
