use std::{io, net::IpAddr, path::Path};

use serde::Deserialize;

fn enabled() -> bool {
    false
}

fn listen_address() -> String {
    "0.0.0.0".to_owned()
}

fn http_port() -> u16 {
    47989
}

fn https_port() -> u16 {
    47984
}

fn rtsp_port() -> u16 {
    48010
}

fn media_socket() -> String {
    "/run/onekvm/extension-media.sock".to_owned()
}

fn admin_socket() -> String {
    "/run/onekvm/extension-control.sock".to_owned()
}

fn frame_rate() -> u32 {
    60
}

fn codec() -> String {
    "h264".to_owned()
}

fn quality_factor() -> f64 {
    1.0
}

fn unique_id() -> String {
    "Generated on first service start".to_owned()
}

fn pairing_pin() -> String {
    "Waiting for a Moonlight client".to_owned()
}

fn client_pin() -> String {
    String::new()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    #[serde(default = "enabled")]
    pub service_enabled: bool,
    #[serde(default = "listen_address")]
    pub listen_address: String,
    #[serde(default = "http_port")]
    pub http_port: u16,
    #[serde(default = "https_port")]
    pub https_port: u16,
    #[serde(default = "rtsp_port")]
    pub rtsp_port: u16,
    #[serde(default = "unique_id")]
    pub unique_id: String,
    #[serde(default = "pairing_pin")]
    pub pairing_pin: String,
    #[serde(default = "client_pin")]
    pub client_pin: String,
    #[serde(default)]
    pub paired_clients: u32,
    #[serde(default = "frame_rate")]
    pub fps: u32,
    #[serde(default = "codec")]
    pub codec: String,
    #[serde(default = "quality_factor")]
    pub quality_factor: f64,
    pub bitrate_kbps: u32,
    pub initial_qp: u32,
    pub min_qp: u32,
    pub max_qp: u32,
    pub gop: u32,
    #[serde(default = "media_socket")]
    pub media_socket: String,
    #[serde(default = "admin_socket")]
    pub admin_socket: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            service_enabled: enabled(),
            listen_address: listen_address(),
            http_port: http_port(),
            https_port: https_port(),
            rtsp_port: rtsp_port(),
            unique_id: unique_id(),
            pairing_pin: pairing_pin(),
            client_pin: client_pin(),
            paired_clients: 0,
            fps: frame_rate(),
            codec: codec(),
            quality_factor: quality_factor(),
            bitrate_kbps: 0,
            initial_qp: 0,
            min_qp: 0,
            max_qp: 0,
            gop: 0,
            media_socket: media_socket(),
            admin_socket: admin_socket(),
        }
    }
}

impl Config {
    pub fn load_existing(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        serde_json::from_str(&text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) if text.trim().is_empty() => Ok(Self::default()),
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.http_port == 0
            || self.https_port == 0
            || self.rtsp_port == 0
            || self.http_port == self.https_port
            || self.http_port == self.rtsp_port
            || self.https_port == self.rtsp_port
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sunshine HTTP, HTTPS, and RTSP ports must be distinct and non-zero",
            ));
        }
        if self.listen_address.parse::<IpAddr>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "listen_address must be an IP address",
            ));
        }
        match self.codec.as_str() {
            "h264" | "h265" => Ok(()),
            value => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported codec {value}"),
            )),
        }
    }

    pub fn video_profile(&self) -> crate::onekvm::VideoProfile {
        crate::onekvm::VideoProfile {
            codec: crate::onekvm::parse_codec(&self.codec).unwrap_or(crate::onekvm::Codec::H264),
            fps: self.fps,
            quality_factor: self.quality_factor,
            bitrate_kbps: self.bitrate_kbps,
            initial_qp: self.initial_qp,
            min_qp: self.min_qp,
            max_qp: self.max_qp,
            gop: self.gop,
        }
    }
}
