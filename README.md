# erand-stream

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

Bounded archive storage and sync for opaque, ordered artifacts. Use `Archive<Store>` to append artifacts, keep immutable snapshots at retained references, and fetch bounded ranges and snapshot chunks. Storage goes through [`witan-store`](https://crates.io/crates/witan-store), which provides memory and SQLite backends.

The archive does not decide what is valid. Applications check the state and finality of what they import against their own checkpoints and treat archive hints and chunk hashes as untrusted.

Storage is capped at 64 MiB by default (`DEFAULT_ARCHIVE_CAPACITY`). Use `Archive::open_with_capacity` or `with_capacity_bytes` to set a different ceiling.

[Archive protocol framing and authentication boundary](WIRE.md)

## Post-quantum mutual TLS

The opt-in `tls-interop` feature serves the archive protocol over [`pqc-tls`](https://crates.io/crates/pqc-tls) using its pure post-quantum provider: ML-KEM-768 key exchange and ML-DSA-65 handshake and certificate signatures from `pqc-kem` and `pqc-sig`. TLS framing and the symmetric ciphers come from Rustls. X.509 checks use [`pqc-pki`](https://crates.io/crates/pqc-pki).

The profile requires mutual TLS 1.3 and the archive ALPN, with resumption and early data turned off. Admission uses separate reader and server rosters from [`witan-trust`](https://crates.io/crates/witan-trust), signed by pinned ML-DSA and SLH-DSA authorities. A newer signed roster invalidates existing leases. The session provider checks freshness and closes the connection when the epoch changes or a lease expires, idle connections included.

The application supplies a trusted minimum roster epoch at startup and feeds signed roster updates into `ArchiveTrust`. Persisting trust checkpoints and distributing signed rosters are up to the application.

The domain-separation labels and the ALPN are fixed wire identifiers and do not change between versions.

## Minimum Rust

1.89

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
