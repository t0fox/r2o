use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn registration_recovers_failed_enable_and_revokes_locally() {
    let mut random = [0; 8];
    assert!(r2o_core::random::fill_exact(&mut random));
    let dir = Scratch(std::env::temp_dir().join(format!(
        "r2o-warp-register-{:016x}",
        u64::from_ne_bytes(random)
    )));
    state::prepare(&dir.0).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/reg", listener.local_addr().unwrap());
    let fixture = thread::spawn(move || {
        let created = json!({
            "id": "test-device", "token": "token-from-fixture", "config": {
                "peers": [{"public_key": STANDARD.encode([23; 32]), "endpoint": {"v4": "162.159.192.10:0", "v6": "2606:4700:100::10"}}],
                "interface": {"addresses": {"v4": "172.16.0.5/32", "v6": "2606:4700:110::9/128"}},
                "client_id": "AQID"
            }
        }).to_string();
        for (index, (request, status, response)) in [
            ("POST /reg HTTP/1.1", "200 OK", created.as_str()),
            ("PATCH /reg/test-device HTTP/1.1", "503 Busy", "{}"),
            ("PATCH /reg/test-device HTTP/1.1", "200 OK", "{}"),
            ("DELETE /reg/test-device HTTP/1.1", "404 Not Found", "{}"),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), request);
            let mut length = 0;
            let mut token = None;
            while {
                line.clear();
                reader.read_line(&mut line).unwrap() > 0 && !line.trim().is_empty()
            } {
                if let Some((header, value)) = line.trim_end().split_once(':') {
                    if header.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse::<usize>().unwrap();
                        assert!(length <= 4096);
                    } else if header.eq_ignore_ascii_case("authorization") {
                        token = Some(value.trim().to_owned());
                    }
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            if index == 0 {
                assert!(token.is_none());
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    decode::<32>(json["key"].as_str().unwrap()).unwrap().len(),
                    32
                );
            } else {
                assert_eq!(token.as_deref(), Some("Bearer token-from-fixture"));
            }
            if matches!(index, 1 | 2) {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["warp_enabled"],
                    true
                );
            }
            write!(socket, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        }
    });
    let client = agent();
    assert!(Account::register_using(&dir.0, &client, &url).is_err());
    let saved = Account::load(&dir.0).unwrap();
    assert_eq!(saved.id, "test-device");
    assert_eq!(saved.reserved, [1, 2, 3]);
    assert_eq!(saved.endpoint, Some("162.159.192.10:0".parse().unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            dir.0
                .join("account.json")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    saved.enable(&client, &url).unwrap();
    saved.revoke_using(&dir.0, &client, &url).unwrap();
    assert!(!dir.0.join("account.json").exists());
    fixture.join().unwrap();
}
