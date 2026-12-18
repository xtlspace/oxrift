use proxy_config::SniffProtocol;

use super::{Probe, Sniffed, domain};

pub(super) fn request(bytes: &[u8], offset: &mut usize) -> Probe {
    if !bytes[0].is_ascii_uppercase() {
        return Probe::Unknown;
    }
    if !bytes[*offset..].windows(2).any(|pair| pair == b"\n\n")
        && !bytes[*offset..].windows(4).any(|quad| quad == b"\r\n\r\n")
    {
        *offset = bytes.len().saturating_sub(3);
        return Probe::NeedMore;
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Probe::NeedMore,
        Err(_) => return Probe::Unknown,
    }
    let authority = match request.path {
        Some(path) if request.method == Some("CONNECT") => {
            path.parse::<::http::uri::Authority>().ok()
        }
        Some(path) => path
            .parse::<::http::Uri>()
            .ok()
            .and_then(|uri| uri.authority().cloned()),
        None => None,
    };
    let name = if let Some(authority) = authority {
        domain(authority.host().as_bytes())
    } else {
        let mut hosts = request
            .headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("host"));
        match (hosts.next(), hosts.next()) {
            (Some(host), None) => ::http::uri::Authority::try_from(host.value)
                .ok()
                .and_then(|authority| domain(authority.host().as_bytes())),
            _ => None,
        }
    };
    Probe::Found(Sniffed {
        protocol: SniffProtocol::Http,
        domain: name,
        outer_name: false,
    })
}
