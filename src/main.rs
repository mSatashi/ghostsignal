//! GhostSignal — covert channel toolkit.
//!
//! Encode data into unusual carriers and decode it back. Includes offline
//! encode/decode for five channels, plus live transport for the DNS and timing
//! channels over UDP/TCP (no root privileges required).
//!
//! Research/educational. Only use on systems and networks you are authorised
//! to test.

mod codec;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Scheme {
    Dns,
    Whitespace,
    Case,
    Timing,
    Header,
}

#[derive(Parser)]
#[command(name = "ghostsignal", version, about = "Covert channel toolkit")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Encode data into a covert carrier (prints to stdout)
    Encode {
        #[arg(long)]
        scheme: Scheme,
        /// Read plaintext from this file (alternative to --text)
        #[arg(long)]
        input: Option<PathBuf>,
        /// Inline plaintext
        #[arg(long)]
        text: Option<String>,
        /// Base delay in ms for the timing channel
        #[arg(long, default_value_t = 50)]
        unit_ms: u64,
        /// Cover text file for the case channel
        #[arg(long)]
        cover: Option<PathBuf>,
    },
    /// Decode a covert carrier back into data (prints to stdout)
    Decode {
        #[arg(long)]
        scheme: Scheme,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 50)]
        unit_ms: u64,
    },
    /// Send data live (DNS over UDP, or timing over TCP)
    Send {
        #[arg(long)]
        scheme: Scheme,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 50)]
        unit_ms: u64,
    },
    /// Receive data live (DNS over UDP, or timing over TCP)
    Recv {
        #[arg(long)]
        scheme: Scheme,
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = 50)]
        unit_ms: u64,
    },
}

const DEFAULT_COVER: &str = "In a quiet corner of the network, packets move in patterns only a careful observer would notice. \
Every query, every delay, every stray space carries a fragment of meaning that ordinary traffic seems to ignore. \
The art of the covert channel is to hide significance inside apparent noise, so that the message becomes indistinguishable \
from the medium that carries it. Practitioners study timing, encoding, and the subtle grammar of protocols, looking for \
the sliver of unused capacity that a sender can bend to their purpose without raising an alarm. A single letter changed \
in a sea of text, a pause that is a little too regular, a name that resolves to nothing — each is a whisper that, \
when reassembled by the receiver, becomes a sentence. The defender's task is the mirror image: to notice the whisper \
before the sentence is complete, and to understand that the most dangerous data is the data that never looks like data at all.";

fn read_data(input: Option<&PathBuf>, text: Option<&str>) -> Vec<u8> {
    if let Some(t) = text {
        return t.as_bytes().to_vec();
    }
    if let Some(p) = input {
        return std::fs::read(p).unwrap_or_else(|e| {
            eprintln!("cannot read {}: {e}", p.display());
            std::process::exit(1);
        });
    }
    eprintln!("provide --input or --text");
    std::process::exit(1);
}

fn read_text(input: Option<&PathBuf>, text: Option<&str>) -> String {
    String::from_utf8_lossy(&read_data(input, text)).to_string()
}

fn cmd_encode(scheme: Scheme, input: Option<&PathBuf>, text: Option<&str>, unit_ms: u64, cover: Option<&PathBuf>) {
    let data = read_data(input, text);
    match scheme {
        Scheme::Dns => {
            for name in codec::dns_encode(&data) {
                println!("{name}");
            }
        }
        Scheme::Whitespace => println!("{}", codec::whitespace_encode(&data)),
        Scheme::Case => {
            let cover_text = match cover {
                Some(p) => std::fs::read_to_string(p).unwrap_or_else(|e| {
                    eprintln!("cannot read cover {}: {e}", p.display());
                    std::process::exit(1);
                }),
                None => DEFAULT_COVER.to_string(),
            };
            match codec::case_encode(&cover_text, &data) {
                Some(s) => println!("{s}"),
                None => {
                    eprintln!("cover text too short for {}-byte payload", data.len());
                    std::process::exit(1);
                }
            }
        }
        Scheme::Timing => {
            let delays = codec::timing_encode(&data, unit_ms);
            let s: Vec<String> = delays.iter().map(|d| d.to_string()).collect();
            println!("{}", s.join(" "));
        }
        Scheme::Header => print!("{}", codec::header_encode(&data)),
    }
}

fn cmd_decode(scheme: Scheme, input: Option<&PathBuf>, text: Option<&str>, unit_ms: u64) {
    let carrier = read_text(input, text);
    let data = match scheme {
        Scheme::Dns => {
            let mut out = Vec::new();
            for tok in carrier.split_whitespace() {
                if let Some(d) = codec::dns_decode(tok) {
                    out.extend(d);
                }
            }
            out
        }
        Scheme::Whitespace => codec::whitespace_decode(&carrier),
        Scheme::Case => codec::case_decode(&carrier),
        Scheme::Timing => {
            let delays: Vec<u64> = carrier
                .split_whitespace()
                .filter_map(|t| t.parse().ok())
                .collect();
            codec::timing_decode(&delays, unit_ms)
        }
        Scheme::Header => codec::header_decode(&carrier),
    };
    println!("{}", String::from_utf8_lossy(&data));
}

async fn dns_send(host: &str, port: u16, data: &[u8]) -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    for name in codec::dns_encode(data) {
        socket.send_to(name.as_bytes(), (host, port)).await?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

async fn dns_recv(bind: &str, port: u16) -> std::io::Result<()> {
    let socket = UdpSocket::bind((bind, port)).await?;
    let mut buf = vec![0u8; 2048];
    loop {
        let recv = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await;
        match recv {
            Ok(Ok((n, _))) => {
                let name = String::from_utf8_lossy(&buf[..n]);
                if let Some(d) = codec::dns_decode(&name) {
                    print!("{}", String::from_utf8_lossy(&d));
                }
            }
            _ => break, // idle timeout or error
        }
    }
    Ok(())
}

async fn timing_send(host: &str, port: u16, delays: &[u64]) -> std::io::Result<()> {
    let mut stream = TcpStream::connect((host, port)).await?;
    for d in delays {
        stream.write_all(&[0u8]).await?;
        tokio::time::sleep(Duration::from_millis(*d)).await;
    }
    let _ = stream.shutdown().await; // signal end of stream
    Ok(())
}

async fn timing_recv(bind: &str, port: u16, unit_ms: u64) -> std::io::Result<()> {
    let listener = TcpListener::bind((bind, port)).await?;
    let (mut sock, _) = listener.accept().await?;
    let mut delays = Vec::new();
    let mut last = Instant::now();
    let mut first = true;
    let mut buf = [0u8; 1];
    loop {
        match sock.read(&mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                if first {
                    first = false;
                } else {
                    delays.push(last.elapsed().as_millis() as u64);
                }
                last = Instant::now();
            }
            Err(_) => break,
        }
    }
    let data = codec::timing_decode(&delays, unit_ms);
    println!("{}", String::from_utf8_lossy(&data));
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Encode { scheme, input, text, unit_ms, cover } => {
            cmd_encode(scheme, input.as_ref(), text.as_deref(), unit_ms, cover.as_ref())
        }
        Cmd::Decode { scheme, input, text, unit_ms } => {
            cmd_decode(scheme, input.as_ref(), text.as_deref(), unit_ms)
        }
        Cmd::Send { scheme, host, port, input, unit_ms } => {
            let data = std::fs::read(&input)?;
            match scheme {
                Scheme::Dns => dns_send(&host, port, &data).await?,
                Scheme::Timing => {
                    let delays = codec::timing_encode(&data, unit_ms);
                    timing_send(&host, port, &delays).await?;
                }
                _ => {
                    eprintln!("live send is supported for --scheme dns and --scheme timing");
                    std::process::exit(1);
                }
            }
            eprintln!("sent {} bytes via {scheme:?}", data.len());
        }
        Cmd::Recv { scheme, bind, port, unit_ms } => match scheme {
            Scheme::Dns => dns_recv(&bind, port).await?,
            Scheme::Timing => timing_recv(&bind, port, unit_ms).await?,
            _ => {
                eprintln!("live receive is supported for --scheme dns and --scheme timing");
                std::process::exit(1);
            }
        },
    }
    Ok(())
}
