mod config;
mod control;
mod crypto;
mod health;
mod identity;
mod input;
mod nvhttp;
mod onekvm;
mod rtsp;
mod stream;
mod userdata;

use std::{
    env,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use tokio::net::TcpListener;

use config::Config;

const DEFAULT_CONFIG_PATH: &str = "/run/onekvm/extensions/sunshine/config.json";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match tokio::task::LocalSet::new().run_until(run()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("onekvm-protocol-sunshine: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut health = false;
    let mut lifecycle = None;
    let mut config_path = env::var_os("ONEKVM_EXTENSION_CONFIG")
        .map(PathBuf::from)
        .map(|path| path.join("config.json"))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--health" => health = true,
            "--config" => {
                config_path = arguments.next().ok_or("--config requires a path")?.into();
            }
            "--lifecycle" => {
                lifecycle = Some(arguments.next().ok_or("--lifecycle requires an action")?);
            }
            _ => return Err(format!("unexpected argument {argument:?}").into()),
        }
    }

    if let Some(action) = lifecycle {
        if action != "enable" && action != "disable" {
            return Err(format!("unsupported lifecycle action {action:?}").into());
        }
        return Ok(());
    }

    if health {
        let config = Config::load_existing(&config_path)?;
        config.validate()?;
        if config.service_enabled {
            health::check(&config).await?;
        }
        return Ok(());
    }

    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = Config::load(&config_path)?;
    config.validate()?;
    if !config.service_enabled {
        return Ok(());
    }

    let onekvm_identity = onekvm::Identity::load()?;
    let bind = config.listen_address.parse::<IpAddr>()?;
    let http = TcpListener::bind(SocketAddr::new(bind, config.http_port)).await?;
    let https = TcpListener::bind(SocketAddr::new(bind, config.https_port)).await?;
    let rtsp = TcpListener::bind(SocketAddr::new(bind, config.rtsp_port)).await?;
    let host = identity::HostIdentity::load()?;
    let tls = host.tls_config()?;
    host.paired_count()?;
    let video = match onekvm::query_video_info(
        &config.media_socket,
        &onekvm_identity,
        &config.video_profile(),
    )
    .await
    {
        Ok(info) => info,
        Err(_) => onekvm::VideoInfo {
            codec: onekvm::parse_codec(&config.codec).unwrap_or(onekvm::Codec::H264),
            width: 1920,
            height: 1080,
            fps: config.fps,
        },
    };
    let state = nvhttp::NvHttp::new(config, config_path, host, onekvm_identity, video);
    state.set_pin(nvhttp::WAITING_FOR_CLIENT);
    let http_state = Arc::clone(&state);
    let rtsp_state = Arc::clone(&state);
    tokio::select! {
        result = nvhttp::serve(http_state, http, https, tls) => result?,
        result = rtsp::serve(rtsp_state, rtsp) => result?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
