use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::input::InputState;
use crate::nvhttp::{NvHttp, SessionRequest};
use crate::onekvm::{ClientMetadata, HidClient, MediaSubscriber};
use crate::stream::VideoSink;

pub async fn serve(state: Arc<NvHttp>) -> io::Result<()> {
    let listener = TcpListener::bind((state.config.listen_address.as_str(), state.config.rtsp_port)).await?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = session(state, stream, peer).await {
                eprintln!("sunshine rtsp: {error}");
            }
        });
    }
}

async fn session(
    state: Arc<NvHttp>,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    let mut video_port = 47998_u16;
    let mut control_port = 47999_u16;
    let mut launched = None;
    loop {
        let Some((method, url, headers, cseq, body)) = read_rtsp(&mut stream).await? else {
            return Ok(());
        };
        match method.as_str() {
            "OPTIONS" => write_rtsp(&mut stream, &cseq, "200 OK", "Public: OPTIONS, DESCRIBE, SETUP, ANNOUNCE, PLAY\r\n", "").await?,
            "DESCRIBE" => {
                let sdp = describe_sdp(&state);
                write_rtsp(
                    &mut stream,
                    &cseq,
                    "200 OK",
                    "Content-Type: application/sdp\r\n",
                    &sdp,
                )
                .await?;
            }
            "SETUP" => {
                if let Some(port) = transport_port(&headers) {
                    if url.contains("audio") {
                    } else if url.contains("control") {
                        control_port = port;
                    } else {
                        video_port = port;
                    }
                }
                write_rtsp(
                    &mut stream,
                    &cseq,
                    "200 OK",
                    &format!("Session: 00000000\r\nTransport: {headers}\r\n"),
                    "",
                )
                .await?;
            }
            "ANNOUNCE" => {
                let _ = body;
                launched = Some(state.take_launch().await);
                write_rtsp(&mut stream, &cseq, "200 OK", "Session: 00000000\r\n", "").await?;
            }
            "PLAY" => {
                if !state.identity.is_paired("", None)? {
                    write_rtsp(&mut stream, &cseq, "401 Unauthorized", "", "").await?;
                    continue;
                }
                write_rtsp(&mut stream, &cseq, "200 OK", "Session: 00000000\r\n", "").await?;
                let session = match launched.take() {
                    Some(session) => session,
                    None => state.take_launch().await,
                };
                let video_client = SocketAddr::new(peer.ip(), video_port);
                let control_client = SocketAddr::new(peer.ip(), control_port);
                tokio::spawn(run_stream(Arc::clone(&state), session, video_client, control_client));
            }
            _ => write_rtsp(&mut stream, &cseq, "501 Not Implemented", "", "").await?,
        }
    }
}

async fn run_stream(
    state: Arc<NvHttp>,
    session: SessionRequest,
    video_client: SocketAddr,
    control_client: SocketAddr,
) {
    if let Err(error) = stream_once(state, session, video_client, control_client).await {
        eprintln!("sunshine stream: {error}");
    }
}

async fn stream_once(
    state: Arc<NvHttp>,
    session: SessionRequest,
    video_client: SocketAddr,
    control_client: SocketAddr,
) -> io::Result<()> {
    let profile = state.config.video_profile();
    let client = ClientMetadata {
        ip: &session.client.ip().to_string(),
        user: None,
        transport: "sunshine",
    };
    let mut subscriber = MediaSubscriber::connect(
        &state.config.media_socket,
        &state.onekvm,
        "encoded",
        Some(&profile),
        Some(&client),
    )
    .await?;
    let mut video = VideoSink::connect(&state.config.listen_address, video_client).await?;
    let control = UdpSocket::bind((state.config.listen_address.as_str(), 0)).await?;
    let hid = HidClient::new(state.config.admin_socket.clone(), state.onekvm.clone());
    let mut input = InputState::new(hid).with_session_key(session.rikey, session.rikeyid);
    let mut buffer = [0_u8; 2048];
    loop {
        tokio::select! {
            frame = subscriber.read_frame() => {
                let frame = frame?;
                video.send_frame(&frame).await?;
            }
            result = control.recv_from(&mut buffer) => {
                let (size, from) = result?;
                if from.ip() != control_client.ip() {
                    continue;
                }
                let _ = input.handle(&buffer[..size]).await;
            }
        }
    }
}

fn describe_sdp(state: &NvHttp) -> String {
    format!(
        "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=OneKVM\r\nt=0 0\r\nm=video 47998 RTP/AVP 96\r\na=x-nv-video[0].clientViewportWd:1920\r\na=x-nv-video[0].clientViewportHt:1080\r\na=x-nv-vqos[0].bitStreamFormat:{}\r\n",
        if state.config.codec == "h265" { 1 } else { 0 }
    )
}

fn transport_port(headers: &str) -> Option<u16> {
    headers
        .split(';')
        .find_map(|part| part.trim().strip_prefix("client_port="))
        .and_then(|value| value.split('-').next()?.parse().ok())
}

async fn read_rtsp(
    stream: &mut tokio::net::TcpStream,
) -> io::Result<Option<(String, String, String, String, String)>> {
    let mut header = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        if stream.read(&mut byte).await? == 0 {
            return Ok(None);
        }
        header.push(byte[0]);
        if header.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if header.len() > 32 << 10 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RTSP header too large"));
        }
    }
    let text = String::from_utf8_lossy(&header);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let url = parts.next().unwrap_or_default().to_owned();
    let mut headers = HashMap::new();
    let mut transport = String::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim().to_owned();
            if key == "transport" {
                transport = value.clone();
            }
            headers.insert(key, value);
        }
    }
    let cseq = headers.get("cseq").cloned().unwrap_or_else(|| "1".to_owned());
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0_usize);
    let mut body = vec![0; length];
    if length > 0 {
        stream.read_exact(&mut body).await?;
    }
    Ok(Some((
        method,
        url,
        transport,
        cseq,
        String::from_utf8_lossy(&body).into_owned(),
    )))
}

async fn write_rtsp(
    stream: &mut tokio::net::TcpStream,
    cseq: &str,
    status: &str,
    extra: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "RTSP/1.0 {status}\r\nCSeq: {cseq}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}
