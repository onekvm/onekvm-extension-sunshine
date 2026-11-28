use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    time::Duration,
};

const SOCKET: &str = "/run/onekvm/extension-userdata-write.sock";

pub fn write<T>(operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    if env::var_os("ONEKVM_EXTENSION_SOCKET").is_none() {
        return operation();
    }

    let mut socket = UnixStream::connect(SOCKET)
        .map_err(|error| io::Error::other(format!("connect to userdata write service: {error}")))?;
    socket.set_read_timeout(Some(Duration::from_secs(16)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(b"W")?;
    let mut reply = BufReader::new(socket);
    check_reply(&mut reply)?;

    let result = operation();
    let release = reply
        .get_ref()
        .shutdown(Shutdown::Write)
        .and_then(|()| check_reply(&mut reply));
    match (result, release) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
        (Err(error), Err(release)) => Err(io::Error::other(format!(
            "{error}; release userdata write lease: {release}"
        ))),
    }
}

fn check_reply(reply: &mut impl BufRead) -> io::Result<()> {
    let mut line = Vec::new();
    reply.take(256).read_until(b'\n', &mut line)?;
    if line == b"ok\n" {
        Ok(())
    } else if line.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "userdata write service closed the connection",
        ))
    } else {
        let line = String::from_utf8_lossy(&line);
        Err(io::Error::other(format!(
            "userdata write service rejected request ({})",
            line.trim_end()
        )))
    }
}
