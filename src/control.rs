use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, AES_128_GCM};
use rusty_enet::{Event, Host, HostSettings, PeerID};
use tokio::io::unix::AsyncFd;

use crate::nvhttp::SessionRequest;

pub enum ControlEvent {
    Ready,
    KeyFrame,
    Input(Vec<u8>),
    Closed,
}

pub struct Control {
    host: Host<UdpSocket>,
    readable: AsyncFd<UdpSocket>,
    key: LessSafeKey,
    client: SocketAddr,
    connect_data: u32,
    peer: Option<PeerID>,
    sequence: u32,
    seen: u64,
    authenticated: bool,
}

impl Control {
    pub fn new(socket: UdpSocket, session: &SessionRequest) -> io::Result<Self> {
        let start = Instant::now();
        socket.set_nonblocking(true)?;
        let readable = AsyncFd::new(socket.try_clone()?)?;
        let host = Host::new(
            socket,
            HostSettings {
                peer_limit: 4,
                channel_limit: 32,
                time: Box::new(move || start.elapsed()),
                ..HostSettings::default()
            },
        )
        .map_err(io::Error::other)?;
        let key = UnboundKey::new(&AES_128_GCM, &session.rikey)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid control key"))?;
        Ok(Self {
            host,
            readable,
            key: LessSafeKey::new(key),
            client: session.client,
            connect_data: session.id,
            peer: None,
            sequence: 0,
            seen: 0,
            authenticated: false,
        })
    }

    pub async fn next(&mut self) -> io::Result<ControlEvent> {
        loop {
            for _ in 0..32 {
                let Some(event) = self.host.service()? else {
                    break;
                };
                match event {
                    Event::Connect { peer, data } => {
                        if peer
                            .address()
                            .is_some_and(|address| address.ip() == self.client.ip())
                            && data == self.connect_data
                            && self.peer.is_none()
                        {
                            peer.set_timeout(4, 1000, 8000);
                            self.peer = Some(peer.id());
                        } else {
                            peer.disconnect_now(0);
                        }
                    }
                    Event::Disconnect { peer, .. } if Some(peer.id()) == self.peer => {
                        return Ok(ControlEvent::Closed);
                    }
                    Event::Receive { peer, packet, .. } if Some(peer.id()) == self.peer => {
                        if let Some((sequence, kind, payload)) = decode(&self.key, packet.data()) {
                            if !accept_sequence(&mut self.sequence, &mut self.seen, sequence) {
                                continue;
                            }
                            if kind == 0x0307 && !self.authenticated {
                                self.authenticated = true;
                                return Ok(ControlEvent::Ready);
                            }
                            if self.authenticated && kind == 0x0302 {
                                return Ok(ControlEvent::KeyFrame);
                            }
                            if self.authenticated && kind == 0x0206 {
                                return Ok(ControlEvent::Input(payload));
                            }
                        }
                    }
                    _ => {}
                }
            }
            tokio::select! {
                readiness = self.readable.readable() => readiness?.clear_ready(),
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    }
}

fn accept_sequence(latest: &mut u32, seen: &mut u64, sequence: u32) -> bool {
    if sequence > *latest {
        *seen = seen.checked_shl(sequence - *latest).unwrap_or(0);
        *latest = sequence;
    }
    let Some(mask) = 1_u64.checked_shl(*latest - sequence) else {
        return false;
    };
    if *seen & mask != 0 {
        return false;
    }
    *seen |= mask;
    true
}

fn decode(key: &LessSafeKey, packet: &[u8]) -> Option<(u32, u16, Vec<u8>)> {
    if packet.len() < 28
        || packet[..2] != [1, 0]
        || usize::from(u16::from_le_bytes(packet[2..4].try_into().ok()?)) != packet.len() - 4
    {
        return None;
    }
    let sequence = u32::from_le_bytes(packet[4..8].try_into().ok()?);
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&packet[4..8]);
    nonce[10..].copy_from_slice(b"CC");
    let tag = Tag::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let mut body = packet[24..].to_vec();
    let plain = key
        .open_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            tag,
            &mut body,
            0..,
        )
        .ok()?;
    let kind = u16::from_le_bytes(plain[..2].try_into().ok()?);
    let length = usize::from(u16::from_le_bytes(plain[2..4].try_into().ok()?));
    (length == plain.len() - 4).then(|| (sequence, kind, plain[4..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::accept_sequence;

    #[test]
    fn accepts_reordering_but_rejects_old_or_repeated_sequences() {
        let (mut latest, mut seen) = (0, 0);
        for sequence in [0, 2, 1, 4, 64] {
            assert!(accept_sequence(&mut latest, &mut seen, sequence));
        }
        for sequence in [0, 1, 4, 64] {
            assert!(!accept_sequence(&mut latest, &mut seen, sequence));
        }
    }
}
