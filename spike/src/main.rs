//! Spike de tamaño: esqueleto con TODAS las piezas del cliente final.
//!
//! No es un cliente funcional: es un andamiaje que ejercita cada subsistema
//! para medir el binario real resultante.
//!
//!   cargo zigbuild --release --target x86_64-unknown-linux-musl

pub mod h2;
pub mod nacl;
pub mod netlink;
pub mod stun;
pub mod tls;

pub mod pb {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/management.rs"));
}

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("all");

    match cmd {
        "key" => {
            let k = nacl::PeerKey::generate();
            println!("pubkey: {}", k.public_base64());
        }
        "proto" => {
            // LoginRequest: setup key + meta, tal y como lo manda el cliente real.
            let req = pb::LoginRequest {
                setup_key: "SK-XXXX".into(),
                meta: Some(pb::PeerSystemMeta {
                    hostname: "thin".into(),
                    go_os: "linux".into(),
                    kernel: "6.6".into(),
                    os: "linux".into(),
                    os_version: "6.6".into(),
                    kernel_version: "6.6".into(),
                    netbird_version: "0.1".into(),
                    // SyncMessageVersion::Base = 0: el cliente NO pide el
                    // formato "components", que obligaría a recomputar el
                    // network map en local.
                    sync_message_version: 0,
                    ..Default::default()
                }),
                jwt_token: String::new(),
                peer_keys: None,
                dns_labels: vec![],
            };
            let enc = prost::Message::encode_to_vec(&req);
            println!("LoginRequest: {} bytes", enc.len());

            // Decodificar un SyncResponse de ejemplo.
            let sync = pb::SyncResponse {
                netbird_config: Some(pb::NetbirdConfig {
                    stuns: vec![pb::HostConfig {
                        uri: "stun:stun.netbird.io:3478".into(),
                        protocol: 0,
                    }],
                    turns: vec![],
                    signal: Some(pb::HostConfig {
                        uri: "signal.netbird.io:443".into(),
                        protocol: 0,
                    }),
                    relay: None,
                    flow: None,
                    metrics: None,
                }),
                peer_config: Some(pb::PeerConfig {
                    address: "100.81.0.1".into(),
                    dns: "100.81.0.1".into(),
                    fqdn: "thin.netbird.cloud".into(),
                    mtu: 1280,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let enc = prost::Message::encode_to_vec(&sync);
            println!("SyncResponse: {} bytes", enc.len());
        }
        "tls" => {
            match tls::client_config() {
                Ok(cfg) => {
                    let mut roots = 0;
                    for c in rustls_native_certs::load_native_certs().certs {
                        let _ = c;
                        roots += 1;
                    }
                    println!("TLS config OK, {} raíces del sistema", roots);
                    let _ = cfg;
                }
                Err(e) => println!("TLS config error: {}", e),
            }
        }
        "grpc" => {
            let mut out = Vec::new();
            h2::settings(&mut out);
            h2::grpc_request(
                1,
                "management.ManagementService/GetServerKey",
                &[],
                &mut out,
            );
            println!("petición h2/gRPC: {} bytes", out.len());
        }
        "wg" => {
            let k = nacl::PeerKey::generate();
            match netlink::create_interface("thinwg0") {
                Ok(idx) => {
                    println!("interfaz thinwg0 creada (ifindex={})", idx);
                    match netlink::detect_layout("thinwg0") {
                        Ok(layout) => {
                            println!("layout netlink: {:?}", layout);
                            if let Err(e) =
                                netlink::set_device(layout, "thinwg0", &k.public_bytes(), 51820)
                            {
                                println!("set_device: {}", e);
                            } else {
                                println!("clave privada y puerto configurados");
                            }
                            let peer = netlink::Peer {
                                public_key: [7u8; 32],
                                allowed_ips: vec!["100.81.0.2".parse().unwrap()],
                                endpoint: Some("1.2.3.4:51820".parse().unwrap()),
                                keepalive: 25,
                            };
                            match netlink::set_peers(layout, "thinwg0", &[peer]) {
                                Ok(()) => println!("peer configurado"),
                                Err(e) => println!("set_peers: {}", e),
                            }
                        }
                        Err(e) => println!("detect_layout: {}", e),
                    }
                }
                Err(e) => println!("create_interface: {} (se necesita root)", e),
            }
        }
        "stun" => {
            let creds = stun::IceCredentials::generate();
            let tid = [0u8; 12];
            let mut txid = [0u8; 12];
            let req = stun::binding_request(&creds, "remote", "pwd", &tid, &mut txid);
            println!("STUN request: {} bytes, ufrag={}", req.len(), creds.ufrag);
        }
        "all" | _ => {
            // Modo por defecto: sólo informa del estado de cada subsistema.
            let k = nacl::PeerKey::generate();
            let mut out = std::io::stdout();
            writeln!(out, "pubkey       {}", k.public_base64()).unwrap();
            writeln!(out, "tls          {:?}", tls::client_config().is_ok()).unwrap();
            let mut o = Vec::new();
            h2::grpc_request(1, "management.ManagementService/Login", &[0u8; 16], &mut o);
            writeln!(out, "h2/grpc      {} bytes", o.len()).unwrap();
            writeln!(
                out,
                "stun         {}",
                stun::IceCredentials::generate().ufrag.len()
            )
            .unwrap();
        }
    }
}
