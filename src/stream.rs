use std::{io, net::SocketAddr};

use tokio::net::UdpSocket;

use crate::onekvm::MediaFrame;

const RTP_HEADER: usize = 16;
const VIDEO_HEADER: usize = 16;
const FRAME_HEADER: usize = 8;
const MAX_SHARDS: usize = 255;

pub struct VideoSink<'a> {
    socket: &'a UdpSocket,
    client: SocketAddr,
    sequence: u32,
    first_pts: Option<i64>,
    frame_index: u32,
    payload_size: usize,
    packet: Vec<u8>,
}

impl<'a> VideoSink<'a> {
    pub fn new(socket: &'a UdpSocket, client: SocketAddr, packet_size: usize) -> Self {
        Self {
            socket,
            client,
            sequence: 0,
            first_pts: None,
            frame_index: 1,
            payload_size: packet_size - VIDEO_HEADER,
            packet: Vec::with_capacity(packet_size + RTP_HEADER),
        }
    }

    pub async fn send_frame(&mut self, frame: &MediaFrame) -> io::Result<()> {
        if frame.payload.is_empty() {
            return Ok(());
        }
        let first_pts = *self.first_pts.get_or_insert(frame.pts_usec);
        let timestamp = (frame
            .pts_usec
            .saturating_sub(first_pts)
            .max(0)
            .saturating_mul(90)
            / 1000) as u32;
        let size = frame.payload.len() + FRAME_HEADER;
        let shards = size.div_ceil(self.payload_size);
        let blocks = shards.div_ceil(MAX_SHARDS);
        if blocks > 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "GameStream video frame is too large",
            ));
        }
        let last_payload = ((size - 1) % self.payload_size + 1) as u16;
        let frame_type = if frame.keyframe { 2 } else { 1 };
        for block in 0..blocks {
            let block_start = block * MAX_SHARDS;
            let count = (shards - block_start).min(MAX_SHARDS);
            for index in 0..count {
                self.packet.clear();
                self.packet.resize(RTP_HEADER + VIDEO_HEADER, 0);
                self.packet[0] = 0x90;
                self.packet[1] = 96;
                self.packet[2..4].copy_from_slice(&(self.sequence as u16).to_be_bytes());
                self.packet[4..8].copy_from_slice(&timestamp.to_be_bytes());
                self.packet[8..12].copy_from_slice(&0x4f4e4b56_u32.to_be_bytes());
                self.packet[16..20].copy_from_slice(&(self.sequence << 8).to_le_bytes());
                self.packet[20..24].copy_from_slice(&self.frame_index.to_le_bytes());
                self.packet[24] =
                    1 | (u8::from(index == 0) << 2) | (u8::from(index + 1 == count) << 1);
                self.packet[26] = 0x10;
                self.packet[27] = ((block as u8) << 4) | (((blocks - 1) as u8) << 6);
                let fec_info = ((count as u32) << 22) | ((index as u32) << 12);
                self.packet[28..32].copy_from_slice(&fec_info.to_le_bytes());

                let offset = (block_start + index) * self.payload_size;
                if offset == 0 {
                    self.packet.extend_from_slice(&[1, 0, 0, frame_type]);
                    self.packet.extend_from_slice(&last_payload.to_le_bytes());
                    self.packet.extend_from_slice(&[0, 0]);
                }
                let start = offset.saturating_sub(FRAME_HEADER);
                let end = (offset + self.payload_size - FRAME_HEADER).min(frame.payload.len());
                self.packet.extend_from_slice(&frame.payload[start..end]);
                self.socket.send_to(&self.packet, self.client).await?;
                self.sequence = self.sequence.wrapping_add(1);
            }
        }
        self.frame_index = self.frame_index.wrapping_add(1);
        Ok(())
    }
}
