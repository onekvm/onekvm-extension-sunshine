mod config;
mod crypto;
mod identity;
mod input;
mod nvhttp;
mod onekvm;
mod rtsp;
mod stream;

use std::{env, path::PathBuf, process::ExitCode, sync::Arc};

use config::Config;

const DEFAULT_CONFIG_PATH: &str = "/run/onekvm/extensions/sunshine/config.json";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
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
        return Ok(());
    }

    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = Config::load(&config_path)?;
    config.validate()?;
    if !config.service_enabled {
        return Ok(());
    }

    let onekvm_identity = onekvm::Identity::load()?;
    let host = identity::HostIdentity::load()?;
    host.publish_settings("Waiting for a Moonlight client")?;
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
    let http_state = Arc::clone(&state);
    let rtsp_state = Arc::clone(&state);
    tokio::select! {
        result = nvhttp::serve(http_state) => result?,
        result = rtsp::serve(rtsp_state) => result?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
