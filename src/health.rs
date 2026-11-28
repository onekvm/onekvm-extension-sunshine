use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout, Instant},
};

use crate::{config::Config, identity::HostIdentity};

pub async fn check(config: &Config) -> io::Result<()> {
    let bind: IpAddr = config.listen_address.parse().map_err(io::Error::other)?;
    let ip = match bind {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let address = SocketAddr::new(ip, config.http_port);
    let deadline = Instant::now() + Duration::from_secs(24);
    loop {
        let result = match HostIdentity::stored_unique_id() {
            Ok(unique_id) => timeout(Duration::from_secs(3), serverinfo(config, address, &unique_id))
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "Sunshine /serverinfo did not respond"))),
            Err(error) => Err(error),
        };
        match result {
            Err(error)
                if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut)
                    && Instant::now() < deadline =>
            {
                sleep(Duration::from_millis(250)).await;
            }
            result => return result,
        }
    }
}

async fn serverinfo(config: &Config, address: SocketAddr, unique_id: &str) -> io::Result<()> {
    let mut socket = TcpStream::connect(address).await?;
    socket
        .write_all(format!("GET /serverinfo HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    let mut response = String::new();
    socket.take(4097).read_to_string(&mut response).await?;
    let valid = response.len() <= 4096
        && response.starts_with("HTTP/1.1 200 OK\r\n")
        && response.split_once("\r\n\r\n").is_some_and(|(_, body)| {
            body.contains("<root status_code=\"200\">")
                && body.contains("<hostname>OneKVM</hostname>")
                && body.contains(&format!("<uniqueid>{unique_id}</uniqueid>"))
                && body.contains(&format!("<HttpsPort>{}</HttpsPort>", config.https_port))
                && body.contains(&format!("<ExternalPort>{}</ExternalPort>", config.http_port))
                && body.ends_with("</root>")
        });
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected Sunshine /serverinfo response"))
    }
}
