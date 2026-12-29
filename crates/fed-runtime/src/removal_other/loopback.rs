use std::{io, net::Ipv4Addr, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_claustrum_client::Secret;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const CALLBACK: &str = "/machine-enroll/complete";
const CLEAN_PAGE: &str = "/machine-enroll/result";
const BROWSER_LIMIT: Duration = Duration::from_secs(2);

pub(super) fn bind_listener(port: u16) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(windows)]
    winnet::set_exclusive_address_use(&socket)?;
    socket.bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into())?;
    socket.listen(16)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

pub(super) fn valid_token(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

pub(super) enum Callback {
    Code(String),
    Declined,
}

fn callback(target: &str, flow_id: &str, handoff: &str) -> Option<Callback> {
    let (path, query) = target.split_once('?')?;
    if path != CALLBACK {
        return None;
    }
    let (mut flow, mut secret, mut outcome) = (false, false, None);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        match name {
            "flow" if !flow && value == flow_id => flow = true,
            "secret"
                if !secret
                    && valid_token(value)
                    && blake3::hash(value.as_bytes()) == blake3::hash(handoff.as_bytes()) =>
            {
                secret = true
            }
            "code" if outcome.is_none() && valid_token(value) => {
                outcome = Some(Callback::Code(value.to_owned()));
            }
            "error" if outcome.is_none() && value == "declined" => {
                outcome = Some(Callback::Declined)
            }
            _ => return None,
        }
    }
    if flow && secret {
        outcome
    } else {
        None
    }
}

pub(super) async fn read_callback(
    socket: &mut TcpStream,
    port: u16,
    flow_id: &str,
    handoff: &str,
) -> Option<Callback> {
    let target = timeout(BROWSER_LIMIT, read_target(socket, port))
        .await
        .ok()??;
    callback(target.expose(), flow_id, handoff)
}

async fn read_target(socket: &mut TcpStream, port: u16) -> Option<Secret<String>> {
    // Neither the request nor its parsing errors go to logs or page content.
    let mut buffer = [0_u8; 8192];
    let mut used = 0;
    let end = loop {
        let read = socket.read(&mut buffer[used..]).await.ok()?;
        if read == 0 {
            return None;
        }
        used += read;
        if let Some(end) = buffer[..used].windows(4).position(|w| w == b"\r\n\r\n") {
            if end + 4 != used {
                return None;
            }
            break end;
        }
    };
    let headers = std::str::from_utf8(&buffer[..end]).ok()?;
    let mut lines = headers.split("\r\n");
    let mut first = lines.next()?.split(' ');
    if first.next()? != "GET" {
        return None;
    }
    let target = first.next()?;
    if first.next()? != "HTTP/1.1" || first.next().is_some() {
        return None;
    }
    let host = format!("127.0.0.1:{port}");
    let mut matched = false;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            if matched || value.trim() != host {
                return None;
            }
            matched = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0")
        {
            return None;
        }
    }
    matched.then(|| Secret::new(target.to_owned()))
}

async fn reply(socket: &mut TcpStream, status: &str, location: &str, body: &str) {
    let answer = format!(
        "HTTP/1.1 {status}\r\n{location}Connection: close\r\nCache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
         Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}", body.len()
    );
    let _ = timeout(BROWSER_LIMIT, socket.write_all(answer.as_bytes())).await;
}

pub(super) async fn refused(socket: &mut TcpStream) {
    reply(socket, "400 Bad Request", "", "<!doctype html><title>Callback not accepted</title><p>The app did not accept this callback.</p>").await;
}

pub(super) async fn accepted(mut socket: TcpStream, listener: TcpListener, port: u16) {
    // Navigate to a fixed, query-free local page without Javascript or a referrer.
    reply(
        &mut socket,
        "303 See Other",
        "Location: /machine-enroll/result\r\n",
        "",
    )
    .await;
    drop(socket);
    let _ = timeout(BROWSER_LIMIT, async {
        while let Ok((mut socket, _)) = listener.accept().await {
            if read_target(&mut socket, port).await.as_ref().is_some_and(|target| target.expose() == CLEAN_PAGE) {
                reply(&mut socket, "200 OK", "", "<!doctype html><title>Return to the app</title><p>You can close this tab and return to the app.</p>").await;
                break;
            }
            refused(&mut socket).await;
        }
    }).await;
}
