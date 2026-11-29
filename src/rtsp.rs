use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::control::{Control, ControlEvent};
use crate::input::InputState;
use crate::nvhttp::{ActiveSession, NvHttp, SessionRequest};
use crate::onekvm::{ClientMetadata, HidClient, MediaSubscriber};
use crate::stream::VideoSink;

const VIDEO_PORT: u16 = 47998;
const CONTROL_PORT: u16 = 47999;
const AUDIO_PORT: u16 = 48000;
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const INVALID: &str = "400 Bad Request";

pub async fn serve(state: Arc<NvHttp>, listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::task::spawn_local(async move {
            if let Ok(Err(error)) = timeout(STREAM_TIMEOUT, request(state, stream, peer)).await {
                eprintln!("sunshine rtsp: {error}");
            }
        });
    }
}

struct Request {
    method: String,
    target: String,
    cseq: u32,
    body: String,
}

async fn request(state: Arc<NvHttp>, mut stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let Some(request) = read_request(&mut stream).await? else {
        return Ok(());
    };
    let mut launch = state.launch.lock().await;
    let Some(pending) = launch
        .as_mut()
        .filter(|pending| pending.client.ip() == peer.ip() && pending.expires > Instant::now())
    else {
        return respond(&mut stream, request.cseq, "454 Session Not Found", "", "").await;
    };

    let mut run = None;
    let session = format!("Session: {:08x}\r\n", pending.id);
    let (status, headers, body) = match request.method.as_str() {
        "OPTIONS" => ("200 OK", "Public: OPTIONS, DESCRIBE, SETUP, ANNOUNCE, PLAY\r\n".to_owned(), String::new()),
        "DESCRIBE" => ("200 OK", "Content-Type: application/sdp\r\n".to_owned(), describe(&state)),
        "SETUP" => match request.target.strip_prefix("streamid=").and_then(|target| target.split('/').next()) {
            Some("audio") => ("200 OK", format!("{session}Transport: unicast;server_port={AUDIO_PORT}\r\nX-SS-Ping-Payload: {}\r\n", pending.ping), String::new()),
            Some("video") => ("200 OK", format!("{session}Transport: unicast;server_port={VIDEO_PORT}\r\nX-SS-Ping-Payload: {}\r\n", pending.ping), String::new()),
            Some("control") => ("200 OK", format!("{session}Transport: unicast;server_port={CONTROL_PORT}\r\nX-SS-Connect-Data: {}\r\n", pending.id), String::new()),
            _ => (INVALID, String::new(), String::new()),
        },
        "ANNOUNCE" => {
            if let Some(size) = packet_size(&request.body, state.config.codec == "h265") {
                pending.packet_size = Some(size);
                ("200 OK", session, String::new())
            } else {
                (INVALID, String::new(), String::new())
            }
        }
        "PLAY" if pending.packet_size.is_some() => {
            let sockets = StreamSockets::bind(stream.local_addr()?).await?;
            let (cancel, canceled) = watch::channel(false);
            let mut active = state.active.lock().await;
            if active.is_some() {
                ("455 Method Not Valid in This State", String::new(), String::new())
            } else {
                let pending = launch.take().expect("pending launch checked");
                *active = Some(ActiveSession { client: peer, id: pending.id, cancel });
                run = Some((sockets, pending, canceled));
                ("200 OK", session, String::new())
            }
        }
        "PLAY" => ("455 Method Not Valid in This State", String::new(), String::new()),
        _ => ("501 Not Implemented", String::new(), String::new()),
    };
    drop(launch);
    let result = respond(&mut stream, request.cseq, status, &headers, &body).await;
    if let Some((sockets, session, canceled)) = run {
        tokio::task::spawn_local(async move {
            let id = session.id;
            if let Err(error) = run_stream(&state, sockets, session, canceled).await {
                eprintln!("sunshine stream: {error}");
            }
            let mut active = state.active.lock().await;
            if active.as_ref().is_some_and(|active| active.id == id) {
                active.take();
            }
        });
    }
    result
}

struct StreamSockets {
    video: UdpSocket,
    control: StdUdpSocket,
    _audio: UdpSocket,
}

impl StreamSockets {
    async fn bind(mut local: SocketAddr) -> io::Result<Self> {
        local.set_port(VIDEO_PORT);
        let video = UdpSocket::bind(local).await?;
        local.set_port(CONTROL_PORT);
        let control = StdUdpSocket::bind(local)?;
        local.set_port(AUDIO_PORT);
        let audio = UdpSocket::bind(local).await?;
        Ok(Self {
            video,
            control,
            _audio: audio,
        })
    }
}

async fn run_stream(
    state: &NvHttp,
    sockets: StreamSockets,
    session: SessionRequest,
    mut canceled: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut control = Control::new(sockets.control, &session)?;
    let handshake = async {
        loop {
            match control.next().await? {
                ControlEvent::Ready => break,
                ControlEvent::Closed => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "control closed before start",
                    ))
                }
                _ => {}
            }
        }
        let mut ping = [0_u8; 32];
        loop {
            let (size, peer) = sockets.video.recv_from(&mut ping).await?;
            if peer.ip() == session.client.ip()
                && size == 20
                && &ping[..16] == session.ping.as_bytes()
            {
                return Ok(peer);
            }
        }
    };
    let video_client = tokio::select! {
        peer = timeout(STREAM_TIMEOUT, handshake) => peer??,
        _ = canceled.changed() => return Ok(()),
    };

    let request_keyframe = AtomicBool::new(false);
    let hid = HidClient::new(state.config.admin_socket.clone(), state.onekvm.clone());
    let mut input = InputState::new(hid);
    let controls = async {
        loop {
            match control.next().await? {
                ControlEvent::KeyFrame => request_keyframe.store(true, Ordering::Relaxed),
                ControlEvent::Input(payload) => {
                    let _ = input.handle(&payload).await;
                }
                ControlEvent::Closed => return Ok(()),
                ControlEvent::Ready => {}
            }
        }
    };
    let result = tokio::select! {
        _ = canceled.changed() => Ok(()),
        result = controls => result,
        result = send_video(state, &sockets.video, video_client, &session, &request_keyframe) => result,
    };
    input.release().await;
    result
}

async fn send_video(
    state: &NvHttp,
    socket: &UdpSocket,
    destination: SocketAddr,
    session: &SessionRequest,
    request_keyframe: &AtomicBool,
) -> io::Result<()> {
    let profile = state.config.video_profile();
    let client = ClientMetadata {
        ip: &session.client.ip().to_string(),
        user: None,
        transport: "sunshine",
    };
    let mut subscriber = timeout(
        STREAM_TIMEOUT,
        MediaSubscriber::connect(
            &state.config.media_socket,
            &state.onekvm,
            "encoded",
            Some(&profile),
            Some(&client),
        ),
    )
    .await??;
    let packet_size = session.packet_size.expect("validated at PLAY");
    let mut video = VideoSink::new(socket, destination, packet_size);
    loop {
        if request_keyframe.swap(false, Ordering::Relaxed) {
            subscriber.request_key_frame().await?;
        }
        let frame = timeout(STREAM_TIMEOUT, subscriber.read_frame()).await??;
        video.send_frame(&frame).await?;
    }
}

fn describe(state: &NvHttp) -> String {
    // Moonlight identifies HEVC-capable GameStream hosts by the parameter-set
    // marker here. OneKVM carries the actual parameter sets in each IDR AU.
    let (codec, hevc_marker) = if state.config.codec == "h265" {
        ("H265", "a=fmtp:96 sprop-parameter-sets=AAAAAU\r\n")
    } else {
        ("H264", "")
    };
    format!(
        "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=OneKVM\r\nt=0 0\r\n\
         m=video {VIDEO_PORT} RTP/AVP 96\r\na=rtpmap:96 {codec}/90000\r\n{hevc_marker}\
         a=x-ss-general.encryptionSupported:1\r\na=x-ss-general.encryptionRequested:1\r\n"
    )
}

fn packet_size(body: &str, hevc: bool) -> Option<usize> {
    let required = |name: &str| {
        body.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.trim().parse::<usize>().ok())
    };
    let size = required("a=x-nv-video[0].packetSize:")?;
    let flags = required("a=x-ss-general.encryptionEnabled:")?;
    let codec = required("a=x-nv-vqos[0].bitStreamFormat:")?;
    ((256..=1456).contains(&size) && flags == 1 && codec == usize::from(hevc)).then_some(size)
}

async fn read_request(stream: &mut TcpStream) -> io::Result<Option<Request>> {
    use std::io::ErrorKind::InvalidData;
    let mut reader = BufReader::new(stream).take(32 * 1024 + 1);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut request = line.split_whitespace();
    let method = request
        .next()
        .ok_or_else(|| io::Error::new(InvalidData, "RTSP method missing"))?
        .to_owned();
    let target = request
        .next()
        .ok_or_else(|| io::Error::new(InvalidData, "RTSP target missing"))?
        .to_owned();
    let mut cseq = None;
    let mut length = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::Error::new(InvalidData, "incomplete RTSP headers"));
        }
        if line == "\r\n" {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.eq_ignore_ascii_case("cseq") {
            cseq = value.trim().parse::<u32>().ok();
        } else if key.eq_ignore_ascii_case("content-length") {
            length = value
                .trim()
                .parse()
                .map_err(|_| io::Error::new(InvalidData, "invalid RTSP body length"))?;
        }
    }
    let cseq = cseq.ok_or_else(|| io::Error::new(InvalidData, "RTSP CSeq missing"))?;
    if length > reader.limit() as usize {
        return Err(io::Error::new(InvalidData, "RTSP request is too large"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    let body = String::from_utf8(body)
        .map_err(|_| io::Error::new(InvalidData, "invalid RTSP text body"))?;
    Ok(Some(Request {
        method,
        target,
        cseq,
        body,
    }))
}

async fn respond(
    stream: &mut TcpStream,
    cseq: u32,
    status: &str,
    headers: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "RTSP/1.0 {status}\r\nCSeq: {cseq}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::packet_size;

    #[test]
    fn announce_requires_matching_codec_encrypted_control_and_bounded_packets() {
        let hevc = "a=x-nv-video[0].packetSize:1024\r\na=x-ss-general.encryptionEnabled:1\r\na=x-nv-vqos[0].bitStreamFormat:1";
        assert_eq!(packet_size(hevc, true), Some(1024));
        assert_eq!(packet_size(hevc, false), None);
        assert_eq!(
            packet_size(&hevc.replace("Enabled:1", "Enabled:0"), true),
            None
        );
        assert_eq!(packet_size(&hevc.replace("1024", "65535"), true), None);
    }
}
