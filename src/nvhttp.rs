use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use aes::Aes128;
use cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::identity::HostIdentity;
use crate::onekvm::{Codec, Identity, VideoInfo};

pub const APP_ID: u32 = 1;
const APP_VERSION: &str = "7.1.431.0";
const GFE_VERSION: &str = "3.23.0.74";

#[derive(Clone)]
pub struct PendingPair {
    pub salt: Vec<u8>,
    pub client_cert: String,
    pub pin: String,
    pub server_challenge: Option<Vec<u8>>,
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
    pub identity: HostIdentity,
    pub onekvm: Identity,
    pub video: Mutex<VideoInfo>,
    pub pending: Mutex<Option<PendingPair>>,
    pub pin: Mutex<String>,
    pub launch: Mutex<Option<SessionRequest>>,
    pub launch_notify: Notify,
    pub busy: Mutex<bool>,
}

impl NvHttp {
    pub fn new(config: Config, identity: HostIdentity, onekvm: Identity, video: VideoInfo) -> Arc<Self> {
        Arc::new(Self {
            config,
            identity,
            onekvm,
            video: Mutex::new(video),
            pending: Mutex::new(None),
            pin: Mutex::new("Waiting for a Moonlight client".to_owned()),
            launch: Mutex::new(None),
            launch_notify: Notify::new(),
            busy: Mutex::new(false),
        })
    }

    pub async fn set_pin(&self, pin: String) -> io::Result<()> {
        *self.pin.lock().await = pin.clone();
        self.identity.publish_settings(&pin)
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

pub async fn serve(state: Arc<NvHttp>) -> io::Result<()> {
    let bind = state.config.listen_address.clone();
    let http = TcpListener::bind((bind.as_str(), state.config.http_port)).await?;
    let https = TcpListener::bind((bind.as_str(), state.config.https_port)).await?;
    let acceptor = TlsAcceptor::from(state.identity.tls_config()?);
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
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            if let Err(error) = serve_tls(state, tls, peer).await {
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
    let (request, query) = read_request(&mut stream).await?;
    let body = handle(&state, &request, &query, peer).await?;
    write_http(&mut stream, &body).await
}

async fn serve_tls<S>(
    state: Arc<NvHttp>,
    mut stream: S,
    peer: SocketAddr,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (request, query) = read_request(&mut stream).await?;
    let body = handle(&state, &request, &query, peer).await?;
    write_http(&mut stream, &body).await
}

async fn read_request<S>(stream: &mut S) -> io::Result<(String, HashMap<String, String>)>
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
    let line = text.lines().next().unwrap_or_default();
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    Ok((path.to_owned(), parse_query(query)))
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
) -> io::Result<String> {
    let path = path.trim_end_matches('/');
    match path {
        "/serverinfo" => serverinfo(state).await,
        "/pair" => pair(state, query).await,
        "/unpair" => {
            Ok(xml("200", "<unpair>1</unpair>"))
        }
        "/applist" => Ok(applist()),
        "/appasset" => Ok(xml("200", "")),
        "/launch" | "/resume" => launch(state, query, peer).await,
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
) -> io::Result<String> {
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
            "<gamesession>1</gamesession><sessionUrl0>rtsp://{}:{}</sessionUrl0>",
            peer.ip(),
            state.config.rtsp_port
        ),
    ))
}

async fn pair(state: &NvHttp, query: &HashMap<String, String>) -> io::Result<String> {
    let phrase = query.get("phrase").map(String::as_str).unwrap_or_default();
    match phrase {
        "getservercert" => {
            let salt = hex::decode(query.get("salt").map(String::as_str).unwrap_or_default())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let client_cert = query
                .get("clientcert")
                .cloned()
                .unwrap_or_default();
            let pin = random_pin();
            state.set_pin(pin.clone()).await?;
            *state.pending.lock().await = Some(PendingPair {
                salt,
                client_cert,
                pin,
                server_challenge: None,
            });
            Ok(xml(
                "200",
                &format!(
                    "<paired>0</paired><plaincert>{}</plaincert>",
                    hex::encode_upper(&state.identity.cert_der)
                ),
            ))
        }
        "clientchallenge" => {
            let mut pending = state.pending.lock().await;
            let Some(pair) = pending.as_mut() else {
                return Ok(xml("400", "<paired>0</paired>"));
            };
            let key = pairing_key(&pair.salt, &pair.pin);
            let challenge = hex::decode(
                query
                    .get("clientchallenge")
                    .map(String::as_str)
                    .unwrap_or_default(),
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let decrypted = aes_ecb_decrypt(&key, &challenge)?;
            let mut hash = Sha256::new();
            hash.update(&decrypted);
            hash.update(&state.identity.cert_der);
            let hashed = hash.finalize();
            let mut server_challenge = vec![0_u8; 16];
            rand::thread_rng().fill_bytes(&mut server_challenge);
            pair.server_challenge = Some(server_challenge.clone());
            let mut plain = server_challenge;
            plain.extend_from_slice(&hashed);
            let encrypted = aes_ecb_encrypt(&key, &plain);
            Ok(xml(
                "200",
                &format!(
                    "<paired>0</paired><challengeresponse>{}</challengeresponse>",
                    hex::encode_upper(encrypted)
                ),
            ))
        }
        "serverchallengeresp" => Ok(xml("200", "<paired>0</paired><pairingsecret>00</pairingsecret>")),
        "clientpairingsecret" => {
            let pending = state.pending.lock().await.take();
            let Some(pair) = pending else {
                return Ok(xml("400", "<paired>0</paired>"));
            };
            state.identity.pair_client(pair.client_cert)?;
            state
                .set_pin("Paired. Start a stream from Moonlight.".to_owned())
                .await?;
            Ok(xml("200", "<paired>1</paired>"))
        }
        _ => Ok(xml("200", "<paired>0</paired>")),
    }
}

pub fn pairing_key(salt: &[u8], pin: &str) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update(pin.as_bytes());
    let digest = hash.finalize();
    let mut key = [0_u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

pub fn aes_ecb_encrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    ecb::Encryptor::<Aes128>::new(key.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
}

pub fn aes_ecb_decrypt(key: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
    ecb::Decryptor::<Aes128>::new(key.into())
        .decrypt_padded_vec_mut::<Pkcs7>(data)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
}

fn random_pin() -> String {
    format!("{:04}", rand::random::<u16>() % 10000)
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
    use super::{aes_ecb_decrypt, aes_ecb_encrypt, pairing_key, parse_mode};

    #[test]
    fn pairing_roundtrip() {
        let key = pairing_key(b"salt-bytes-here!", "1234");
        let encrypted = aes_ecb_encrypt(&key, b"challenge-data!!");
        let decrypted = aes_ecb_decrypt(&key, &encrypted).unwrap();
        assert_eq!(decrypted, b"challenge-data!!");
    }

    #[test]
    fn parses_stream_mode() {
        assert_eq!(parse_mode("1280x720x60"), (1280, 720, 60));
    }
}
