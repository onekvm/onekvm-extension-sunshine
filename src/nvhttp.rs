use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use rand::RngCore;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::crypto::{self, is_pairing_pin};
use crate::identity::HostIdentity;
use crate::onekvm::{Codec, Identity, VideoInfo};

pub const APP_ID: u32 = 1;
const APP_VERSION: &str = "7.1.431.0";
const GFE_VERSION: &str = "3.23.0.74";
pub const WAITING_FOR_CLIENT: &str = "Waiting for a Moonlight client";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairPhase {
    GetServerCert,
    ClientChallenge,
    ServerChallengeResp,
}

#[derive(Clone)]
pub struct PendingPair {
    unique_id: String,
    pub salt: Vec<u8>,
    pub client_cert: String,
    pub pin: String,
    pub server_challenge: Option<Vec<u8>>,
    pub server_secret: Option<Vec<u8>>,
    pub client_hash: Option<Vec<u8>>,
    phase: PairPhase,
}

pub struct SessionRequest {
    pub client: SocketAddr,
    pub width: u16,
    pub height: u16,
    pub fps: u32,
    pub rikey: [u8; 16],
    pub rikeyid: u32,
}

pub struct NvHttp {
    pub config: Config,
    pub config_path: PathBuf,
    pub identity: HostIdentity,
    pub onekvm: Identity,
    pub video: Mutex<VideoInfo>,
    pub pending: Mutex<Option<PendingPair>>,
    pair_confirmation: Mutex<Option<String>>,
    injected_pin: Mutex<Option<String>>,
    pin_notify: Notify,
    pub launch: Mutex<Option<SessionRequest>>,
    pub launch_notify: Notify,
    pub busy: Mutex<bool>,
}

impl NvHttp {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        identity: HostIdentity,
        onekvm: Identity,
        video: VideoInfo,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            config_path,
            identity,
            onekvm,
            video: Mutex::new(video),
            pending: Mutex::new(None),
            pair_confirmation: Mutex::new(None),
            injected_pin: Mutex::new(None),
            pin_notify: Notify::new(),
            launch: Mutex::new(None),
            launch_notify: Notify::new(),
            busy: Mutex::new(false),
        })
    }

    pub async fn submit_pin(&self, pin: String) {
        *self.injected_pin.lock().await = Some(pin);
        self.pin_notify.notify_waiters();
    }

    async fn wait_for_client_pin(&self) -> io::Result<String> {
        let previous = Config::load(&self.config_path)
            .map(|config| config.client_pin)
            .unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(pin) = self.injected_pin.lock().await.take() {
                if is_pairing_pin(&pin) {
                    return Ok(pin);
                }
            }
            if let Ok(config) = Config::load(&self.config_path) {
                let pin = config.client_pin.trim().to_owned();
                if is_pairing_pin(&pin) && pin != previous {
                    return Ok(pin);
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pairing PIN was not entered",
                ));
            }
            tokio::select! {
                _ = self.pin_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }

    pub fn set_pin(&self, pin: &str) {
        if let Err(error) = self.identity.publish_settings(pin) {
            eprintln!("sunshine: publish settings: {error}");
        }
    }

    pub async fn take_launch(&self) -> SessionRequest {
        loop {
            if let Some(request) = self.launch.lock().await.take() {
                return request;
            }
            self.launch_notify.notified().await;
        }
    }
}

pub async fn serve(
    state: Arc<NvHttp>,
    http: TcpListener,
    https: TcpListener,
    tls: Arc<ServerConfig>,
) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let http_state = Arc::clone(&state);
    let https_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = http.accept().await else {
                continue;
            };
            let state = Arc::clone(&http_state);
            tokio::spawn(async move {
                if let Err(error) = serve_http(state, stream, peer, false).await {
                    eprintln!("sunshine http: {error}");
                }
            });
        }
    });
    loop {
        let Ok((stream, peer)) = https.accept().await else {
            continue;
        };
        let state = Arc::clone(&https_state);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let local = stream.local_addr().unwrap_or(peer);
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            if let Err(error) = serve_tls(state, tls, peer, local).await {
                eprintln!("sunshine https: {error}");
            }
        });
    }
}

async fn serve_http(
    state: Arc<NvHttp>,
    mut stream: TcpStream,
    peer: SocketAddr,
    _tls: bool,
) -> io::Result<()> {
    let local = stream.local_addr().unwrap_or(peer);
    let (request, query, host) = read_request(&mut stream).await?;
    let body = handle(&state, &request, &query, peer, local, host.as_deref(), false).await?;
    write_http(&mut stream, &body).await
}

async fn serve_tls<S>(
    state: Arc<NvHttp>,
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (request, query, host) = read_request(&mut stream).await?;
    let body = handle(&state, &request, &query, peer, local, host.as_deref(), true).await?;
    write_http(&mut stream, &body).await
}

async fn read_request<S>(stream: &mut S) -> io::Result<(String, HashMap<String, String>, Option<String>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    loop {
        let mut byte = [0_u8; 1];
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed NVHTTP request",
            ));
        }
        buffer.push(byte[0]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > 16 << 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NVHTTP request is too large",
            ));
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = text.lines();
    let line = lines.next().unwrap_or_default();
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut host = None;
    for header in lines {
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.trim().to_owned());
            break;
        }
    }
    Ok((path.to_owned(), parse_query(query), host))
}

async fn write_http<S>(stream: &mut S, body: &str) -> io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

async fn handle(
    state: &NvHttp,
    path: &str,
    query: &HashMap<String, String>,
    peer: SocketAddr,
    local: SocketAddr,
    host: Option<&str>,
    tls: bool,
) -> io::Result<String> {
    let path = path.trim_end_matches('/');
    match path {
        "/serverinfo" => serverinfo(state).await,
        "/pair" => pair(state, query).await,
        "/unpair" => {
            if !tls || !state.identity.is_paired("", None)? {
                return Ok(xml("401", "<error>client is not paired</error>"));
            }
            let mut confirmation = state.pair_confirmation.lock().await;
            let identity = state.identity.clone();
            if let Err(error) = tokio::task::spawn_blocking(move || identity.unpair_all()).await? {
                eprintln!("sunshine: unpair clients: {error}");
                return Ok(xml("500", "<unpair>0</unpair><error>could not save paired clients</error>"));
            }
            *confirmation = None;
            state.set_pin(WAITING_FOR_CLIENT);
            Ok(xml("200", "<unpair>1</unpair>"))
        }
        "/applist" => {
            if !tls || !state.identity.is_paired("", None)? {
                return Ok(xml("401", "<error>client is not paired</error>"));
            }
            Ok(applist())
        }
        "/appasset" => Ok(xml("200", "")),
        "/launch" | "/resume" => {
            if !tls {
                return Ok(xml("401", "<error>HTTPS required</error>"));
            }
            launch(state, query, peer, local, host).await
        }
        "/cancel" => {
            *state.busy.lock().await = false;
            Ok(xml("200", "<cancel>1</cancel>"))
        }
        _ => Ok(xml("404", "<error>not found</error>")),
    }
}

async fn serverinfo(state: &NvHttp) -> io::Result<String> {
    let video = state.video.lock().await.clone();
    let paired = state.identity.paired_count()? > 0;
    let busy = *state.busy.lock().await;
    let codec_mode = match video.codec {
        Codec::H265 => 0x00000301,
        _ => 0x00000003,
    };
    let state_name = if busy {
        "SUNSHINE_SERVER_BUSY"
    } else {
        "SUNSHINE_SERVER_FREE"
    };
    let current_game = if busy { APP_ID } else { 0 };
    Ok(xml(
        "200",
        &format!(
            "<hostname>OneKVM</hostname>\
             <appversion>{APP_VERSION}</appversion>\
             <GfeVersion>{GFE_VERSION}</GfeVersion>\
             <uniqueid>{}</uniqueid>\
             <HttpsPort>{}</HttpsPort>\
             <ExternalPort>{}</ExternalPort>\
             <mac>00:00:00:00:00:00</mac>\
             <LocalIP>{}</LocalIP>\
             <PairStatus>{}</PairStatus>\
             <currentgame>{current_game}</currentgame>\
             <state>{state_name}</state>\
             <MaxLumaPixelsHEVC>{}</MaxLumaPixelsHEVC>\
             <ServerCodecModeSupport>{codec_mode}</ServerCodecModeSupport>\
             <gputype>OneKVM</gputype>\
             <gsVersion>{GFE_VERSION}</gsVersion>\
             <isSupported>1</isSupported>",
            state.identity.unique_id,
            state.config.https_port,
            state.config.http_port,
            state.config.listen_address,
            if paired { 1 } else { 0 },
            if video.codec == Codec::H265 {
                1869449984_u32
            } else {
                0
            },
        ),
    ))
}

fn applist() -> String {
    xml(
        "200",
        &format!(
            "<App><IsHdr>0</IsHdr><AppTitle>OneKVM</AppTitle><ID>{APP_ID}</ID><IsAppCollectorGame>0</IsAppCollectorGame></App>"
        ),
    )
}

async fn launch(
    state: &NvHttp,
    query: &HashMap<String, String>,
    peer: SocketAddr,
    local: SocketAddr,
    host: Option<&str>,
) -> io::Result<String> {
    if !state.identity.is_paired("", None)? {
        return Ok(xml("401", "<error>client is not paired</error>"));
    }
    let rikey = parse_rikey(query.get("rikey").map(String::as_str).unwrap_or_default())?;
    let rikeyid = query
        .get("rikeyid")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let (width, height, fps) = parse_mode(query.get("mode").map(String::as_str).unwrap_or("1920x1080x60"));
    *state.launch.lock().await = Some(SessionRequest {
        client: peer,
        width,
        height,
        fps,
        rikey,
        rikeyid,
    });
    *state.busy.lock().await = true;
    state.launch_notify.notify_waiters();
    tokio::time::sleep(Duration::from_millis(20)).await;
    Ok(xml(
        "200",
        &format!(
            "<gamesession>1</gamesession><sessionUrl0>{}</sessionUrl0>",
            rtsp_session_url(local, host, state.config.rtsp_port)
        ),
    ))
}

pub fn rtsp_session_url(local: SocketAddr, host: Option<&str>, port: u16) -> String {
    let hostname = if !local.ip().is_unspecified() {
        if local.is_ipv6() {
            format!("[{}]", local.ip())
        } else {
            local.ip().to_string()
        }
    } else {
        host_name(host).to_owned()
    };
    format!("rtsp://{hostname}:{port}")
}

fn host_name(host: Option<&str>) -> &str {
    let Some(header) = host else {
        return "127.0.0.1";
    };
    if let Some(rest) = header.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("127.0.0.1");
    }
    match header.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => header,
    }
}

async fn pair(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    // Moonlight identifies the three challenge exchanges by their parameter.
    let phrase = query
        .get("phrase")
        .map(String::as_str)
        .or_else(|| {
            ["clientchallenge", "serverchallengeresp", "clientpairingsecret"]
                .into_iter()
                .find(|phase| query.contains_key(*phase))
        })
        .unwrap_or_default();
    match phrase {
        "getservercert" => pair_getservercert(state, query).await,
        "clientchallenge" => pair_clientchallenge(state, query).await,
        "serverchallengeresp" => pair_serverchallengeresp(state, query).await,
        "clientpairingsecret" => pair_clientpairingsecret(state, query).await,
        "pairchallenge" => {
            let client = query.get("uniqueid").map(String::as_str).unwrap_or_default();
            let confirmation = state.pair_confirmation.lock().await;
            let info = if confirmation.as_deref() == Some(client) {
                "<paired>1</paired>"
            } else {
                "<paired>0</paired>"
            };
            Ok(xml("200", info))
        }
        _ => Ok(xml("200", "<paired>0</paired>")),
    }
}

async fn fail_pair(state: &NvHttp, message: &str) -> io::Result<String> {
    *state.pending.lock().await = None;
    state.set_pin(WAITING_FOR_CLIENT);
    Ok(xml("400", &format!("<paired>0</paired><error>{message}</error>")))
}

async fn pair_getservercert(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    let salt = hex::decode(query.get("salt").map(String::as_str).unwrap_or_default())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if salt.len() < 16 {
        return fail_pair(state, "salt too short").await;
    }
    let client_cert = decode_client_cert(query.get("clientcert").map(String::as_str).unwrap_or_default())?;
    *state.pair_confirmation.lock().await = None;
    state.set_pin("Enter the PIN shown in Moonlight");
    let pin = match state.wait_for_client_pin().await {
        Ok(pin) => pin,
        Err(_) => return fail_pair(state, "pairing PIN was not entered").await,
    };
    *state.pending.lock().await = Some(PendingPair {
        unique_id: query.get("uniqueid").cloned().unwrap_or_default(),
        salt,
        client_cert,
        pin,
        server_challenge: None,
        server_secret: None,
        client_hash: None,
        phase: PairPhase::GetServerCert,
    });
    Ok(xml(
        "200",
        &format!(
            "<paired>1</paired><plaincert>{}</plaincert>",
            hex::encode_upper(state.identity.cert_pem.as_bytes())
        ),
    ))
}

async fn pair_clientchallenge(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    let mut pending = state.pending.lock().await;
    let Some(pair) = pending.as_mut() else {
        drop(pending);
        return fail_pair(state, "no pairing session").await;
    };
    if pair.phase != PairPhase::GetServerCert {
        drop(pending);
        return fail_pair(state, "out of order clientchallenge").await;
    }
    let key = crypto::pairing_key(&pair.salt, &pair.pin);
    let challenge = hex::decode(
        query
            .get("clientchallenge")
            .map(String::as_str)
            .unwrap_or_default(),
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let decrypted = crypto::aes_ecb_decrypt(&key, &challenge)?;
    let server_sig = state.identity.certificate_signature()?;
    let mut server_secret = vec![0_u8; 16];
    rand::thread_rng().fill_bytes(&mut server_secret);
    let hashed = crypto::sha256(&[&decrypted, &server_sig, &server_secret]);
    let mut server_challenge = vec![0_u8; 16];
    rand::thread_rng().fill_bytes(&mut server_challenge);
    let mut plain = hashed;
    plain.extend_from_slice(&server_challenge);
    let encrypted = crypto::aes_ecb_encrypt(&key, &plain)?;
    pair.server_challenge = Some(server_challenge);
    pair.server_secret = Some(server_secret);
    pair.phase = PairPhase::ClientChallenge;
    Ok(xml(
        "200",
        &format!(
            "<paired>1</paired><challengeresponse>{}</challengeresponse>",
            hex::encode_upper(encrypted)
        ),
    ))
}

async fn pair_serverchallengeresp(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    let mut pending = state.pending.lock().await;
    let Some(pair) = pending.as_mut() else {
        drop(pending);
        return fail_pair(state, "no pairing session").await;
    };
    if pair.phase != PairPhase::ClientChallenge {
        drop(pending);
        return fail_pair(state, "out of order serverchallengeresp").await;
    }
    let Some(server_secret) = pair.server_secret.clone() else {
        drop(pending);
        return fail_pair(state, "missing server secret").await;
    };
    let key = crypto::pairing_key(&pair.salt, &pair.pin);
    let encrypted = hex::decode(
        query
            .get("serverchallengeresp")
            .map(String::as_str)
            .unwrap_or_default(),
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let decrypted = crypto::aes_ecb_decrypt(&key, &encrypted)?;
    pair.client_hash = Some(decrypted);
    pair.phase = PairPhase::ServerChallengeResp;
    let signature = state.identity.sign256(&server_secret)?;
    let mut pairing_secret = server_secret;
    pairing_secret.extend_from_slice(&signature);
    Ok(xml(
        "200",
        &format!(
            "<paired>1</paired><pairingsecret>{}</pairingsecret>",
            hex::encode_upper(pairing_secret)
        ),
    ))
}

async fn pair_clientpairingsecret(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    let pending = state.pending.lock().await.take();
    let Some(pair) = pending else {
        return fail_pair(state, "no pairing session").await;
    };
    if pair.phase != PairPhase::ServerChallengeResp {
        return fail_pair(state, "out of order clientpairingsecret").await;
    }
    let secret = hex::decode(
        query
            .get("clientpairingsecret")
            .map(String::as_str)
            .unwrap_or_default(),
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if secret.len() <= 16 {
        return fail_pair(state, "client pairing secret too short").await;
    }
    let client_secret = &secret[..16];
    let client_signature = &secret[16..];
    let Some(server_challenge) = pair.server_challenge.as_deref() else {
        return fail_pair(state, "missing server challenge").await;
    };
    let Some(client_hash) = pair.client_hash.as_deref() else {
        return fail_pair(state, "missing client hash").await;
    };
    let client_cert_sig = HostIdentity::client_certificate_signature(&pair.client_cert)?;
    let expected = crypto::sha256(&[server_challenge, &client_cert_sig, client_secret]);
    let verified = HostIdentity::verify_client_secret(&pair.client_cert, client_secret, client_signature)?;
    if expected != client_hash || !verified {
        return fail_pair(state, "client pairing secret mismatch").await;
    }
    let mut confirmation = state.pair_confirmation.lock().await;
    let identity = state.identity.clone();
    let result = tokio::task::spawn_blocking(move || identity.pair_client(pair.client_cert)).await?;
    if let Err(error) = result {
        eprintln!("sunshine: pair client: {error}");
        state.set_pin(WAITING_FOR_CLIENT);
        return Ok(xml("500", "<paired>0</paired><error>could not save paired clients</error>"));
    }
    *confirmation = Some(pair.unique_id);
    state.set_pin("Paired. Start a stream from Moonlight.");
    Ok(xml("200", "<paired>1</paired>"))
}

fn decode_client_cert(value: &str) -> io::Result<String> {
    if value.contains("BEGIN CERTIFICATE") {
        return Ok(value.to_owned());
    }
    let decoded = hex::decode(value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if decoded.windows(27).any(|window| window == b"-----BEGIN CERTIFICATE-----") {
        return Ok(String::from_utf8_lossy(&decoded).into_owned());
    }
    Ok(crate::identity::pem_block("CERTIFICATE", &decoded))
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut values = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        values.insert(url_decode(key), url_decode(value));
    }
    values
}

fn url_decode(value: &str) -> String {
    let mut bytes = Vec::new();
    let chars: Vec<char> = value.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '+' => bytes.push(b' '),
            '%' if index + 2 < chars.len() => {
                let hex: String = chars[index + 1..index + 3].iter().collect();
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    bytes.push(byte);
                    index += 3;
                    continue;
                }
                bytes.push(b'%');
            }
            other => bytes.extend(other.encode_utf8(&mut [0; 4]).as_bytes()),
        }
        index += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn parse_rikey(value: &str) -> io::Result<[u8; 16]> {
    let bytes = hex::decode(value).unwrap_or_default();
    let mut key = [0_u8; 16];
    if bytes.len() >= 16 {
        key.copy_from_slice(&bytes[..16]);
    } else {
        rand::thread_rng().fill_bytes(&mut key);
    }
    Ok(key)
}

fn parse_mode(value: &str) -> (u16, u16, u32) {
    let mut parts = value.split('x');
    let width = parts.next().and_then(|item| item.parse().ok()).unwrap_or(1920);
    let height = parts.next().and_then(|item| item.parse().ok()).unwrap_or(1080);
    let fps = parts.next().and_then(|item| item.parse().ok()).unwrap_or(60);
    (width, height, fps)
}

fn xml(status: &str, body: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\" ?><root status_code=\"{status}\">{body}</root>")
}

#[cfg(test)]
mod tests {
    use super::{host_name, parse_mode, rtsp_session_url};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn parses_stream_mode() {
        assert_eq!(parse_mode("1280x720x60"), (1280, 720, 60));
    }

    #[test]
    fn session_url_uses_local_address() {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 47984);
        assert_eq!(
            rtsp_session_url(local, Some("192.168.1.8:47984"), 48010),
            "rtsp://192.168.1.20:48010"
        );
    }

    #[test]
    fn session_url_falls_back_to_host_header() {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 47984);
        assert_eq!(
            rtsp_session_url(local, Some("192.168.1.20:47989"), 48010),
            "rtsp://192.168.1.20:48010"
        );
        assert_eq!(host_name(Some("[fe80::1]:47989")), "fe80::1");
    }

    #[tokio::test]
    async fn skipped_pairing_secret_is_rejected() {
        use crate::config::Config;
        use crate::identity::HostIdentity;
        use crate::onekvm::{Codec, Identity, VideoInfo};
        use super::{pair, NvHttp};
        use std::collections::HashMap;

        let dir = std::env::temp_dir().join(format!(
            "onekvm-sunshine-pair-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("ONEKVM_EXTENSION_DATA", &dir);
        let identity = HostIdentity::load_from(&dir).unwrap();
        identity.unpair_all().unwrap();
        let state = NvHttp::new(
            Config::default(),
            dir.join("config.json"),
            identity,
            Identity {
                extension_id: "sunshine".into(),
                token: "0".repeat(64),
            },
            VideoInfo {
                codec: Codec::H264,
                width: 1920,
                height: 1080,
                fps: 60,
            },
        );
        let mut query = HashMap::new();
        query.insert("phrase".into(), "clientpairingsecret".into());
        let body = pair(&state, &query).await.unwrap();
        assert!(body.contains("status_code=\"400\""), "{body}");
        assert_eq!(state.identity.paired_count().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
