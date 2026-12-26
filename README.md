# 📡 GhostSignal

> A **covert channel toolkit** — hide data in DNS, timing, whitespace, letter case and HTTP headers.

GhostSignal is a research catalogue of *how* data can exfiltrate when the payload
is too obvious. It implements five covert channels end-to-end — encode, decode,
and (for two of them) live transport — with no root privileges required.

## Why it's "bizarre"

Each channel is deliberately weird:

| Channel | Carrier | Bit encoding |
|---------|---------|--------------|
| `dns` | query names (`*.ghostsignal.io`) | data as hex labels |
| `timing` | inter-packet gaps | short delay = 0, 3× delay = 1 |
| `whitespace` | trailing spaces/tabs | space = 0, tab = 1 |
| `case` | letter casing in cover text | lowercase = 0, uppercase = 1 |
| `header` | HTTP `X-Covert-Data` header | hex value |

All bit-level channels use a 32-bit length prefix so the receiver knows where the
message ends.

## Quick start

```bash
# Offline: encode/decode every channel
cargo run --release -- encode --scheme dns   --text "hello covert world"
cargo run --release -- encode --scheme timing --text "secret" --unit-ms 50
cargo run --release -- encode --scheme case  --text "secret" | cargo run --release -- decode --scheme case --text "$(cat)"

# Live DNS channel (UDP)
cargo run --release -- recv --scheme dns --port 5353 &
cargo run --release -- send --scheme dns --host 127.0.0.1 --port 5353 --input secret.txt

# Live timing channel (TCP)
cargo run --release -- recv --scheme timing --port 5354 --unit-ms 50 &
cargo run --release -- send --scheme timing --host 127.0.0.1 --port 5354 --input secret.txt --unit-ms 50
```

## Examples

```bash
# whitespace: the message is invisible in a normal editor
$ echo -n "hi" | cargo run --release -- encode --scheme whitespace --input /dev/stdin
The quick brown fox jumps over the lazy dog — line 0 
The quick brown fox jumps over the lazy dog — line 1  
...
```

## Security & legal

- **Research/educational.** Covert channels are dual-use; only use them on systems
  and networks you are authorised to test.
- The live DNS channel does *not* touch real DNS infrastructure — it is a
  point-to-point UDP stream between two GhostSignal instances.

## License

[MIT](LICENSE)
