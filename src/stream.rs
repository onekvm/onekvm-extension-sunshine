use std::net::SocketAddr;

use tokio::net::UdpSocket;

use crate::onekvm::MediaFrame;

const FLAG_CONTAINS_PIC_DATA: u8 = 0x01;
const FLAG_EOF: u8 = 0x02;
const FLAG_SOF: u8 = 0x04;
const SHORT_HEADER_CODED: u8 = 0x01;
const MAX_PAYLOAD: usize = 970;

pub struct VideoSink {
    socket: UdpSocket,
    client: SocketAddr,
    sequence: u16,
    timestamp: u32,
    frame_index: u32,
}

impl VideoSink {
    pub async fn connect(bind: &str, client: SocketAddr) -> std::io::Result<Self> {
        let socket = UdpSocket::bind((bind, 0)).await?;
        Ok(Self {
            socket,
            client,
            sequence: 0,
            timestamp: 0,
            frame_index: 0,
        })
    }

    pub async fn send_frame(&mut self, frame: &MediaFrame) -> std::io::Result<()> {
        let nals = split_nals(&frame.payload);
        let chunks = packetize(&nals);
        if chunks.is_empty() {
            return Ok(());
        }
        let frame_type = if frame.keyframe { 1 } else { 2 };
        for (index, chunk) in chunks.iter().enumerate() {
            let first = index == 0;
            let last = index + 1 == chunks.len();
            let mut packet = Vec::with_capacity(32 + chunk.len());
            packet.extend_from_slice(&rtp_header(self.sequence, self.timestamp, last));
            packet.extend_from_slice(&nv_video_header(self.frame_index, first, last, index as u32));
            if first {
                packet.extend_from_slice(&[SHORT_HEADER_CODED, frame_type, 0, 0, 0, 0, 0, 0]);
            }
            packet.extend_from_slice(chunk);
            self.socket.send_to(&packet, self.client).await?;
            self.sequence = self.sequence.wrapping_add(1);
        }
        self.frame_index = self.frame_index.wrapping_add(1);
        let fps = if frame.duration_usec == 0 {
            60
        } else {
            (1_000_000 / frame.duration_usec).max(1)
        };
        self.timestamp = self.timestamp.wrapping_add(90_000 / fps);
        Ok(())
    }
}

fn rtp_header(sequence: u16, timestamp: u32, marker: bool) -> [u8; 12] {
    let mut header = [0_u8; 12];
    header[0] = 0x80;
    header[1] = if marker { 0x80 | 96 } else { 96 };
    header[2..4].copy_from_slice(&sequence.to_be_bytes());
    header[4..8].copy_from_slice(&timestamp.to_be_bytes());
    header[8..12].copy_from_slice(&0x4f4e4b56_u32.to_be_bytes());
    header
}

fn nv_video_header(frame_index: u32, first: bool, last: bool, packet_index: u32) -> [u8; 16] {
    let mut flags = FLAG_CONTAINS_PIC_DATA;
    if first {
        flags |= FLAG_SOF;
    }
    if last {
        flags |= FLAG_EOF;
    }
    let mut header = [0_u8; 16];
    header[0..4].copy_from_slice(&packet_index.to_le_bytes());
    header[4..8].copy_from_slice(&frame_index.to_le_bytes());
    header[8] = flags;
    header
}

pub fn split_nals(payload: &[u8]) -> Vec<&[u8]> {
    let mut nals = Vec::new();
    let mut index = 0;
    while index + 3 < payload.len() {
        let start = if payload[index..].starts_with(&[0, 0, 0, 1]) {
            index + 4
        } else if payload[index..].starts_with(&[0, 0, 1]) {
            index + 3
        } else {
            index += 1;
            continue;
        };
        let mut end = payload.len();
        let mut search = start;
        while search + 3 < payload.len() {
            if payload[search..].starts_with(&[0, 0, 0, 1]) || payload[search..].starts_with(&[0, 0, 1])
            {
                end = search;
                break;
            }
            search += 1;
        }
        if start < end {
            nals.push(&payload[start..end]);
        }
        index = end;
    }
    if nals.is_empty() && !payload.is_empty() {
        nals.push(payload);
    }
    nals
}

fn packetize<'a>(nals: &'a [&'a [u8]]) -> Vec<&'a [u8]> {
    let mut packets = Vec::new();
    for nal in nals {
        if nal.is_empty() {
            continue;
        }
        let mut offset = 0;
        while offset < nal.len() {
            let end = (offset + MAX_PAYLOAD).min(nal.len());
            packets.push(&nal[offset..end]);
            offset = end;
        }
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::split_nals;

    #[test]
    fn splits_annex_b() {
        let payload = [0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3];
        let nals = split_nals(&payload);
        assert_eq!(nals.len(), 2);
        assert_eq!(nals[0], &[0x67, 1, 2]);
        assert_eq!(nals[1], &[0x68, 3]);
    }
}
