# tls

English | [简体中文](README.zh-CN.md)

Pure-Lin **RFC 8446 TLS 1.3** client, server, mutual TLS (**mTLS**) authentication, X.509 v3 certificate verifier, **X25519MLKEM768** post-quantum hybrid key exchange, and native **HTTPS/1.1** client — powered by hardware-accelerated `std.crypto` / `std.encoding` and `lin-community/pqc`, with zero `std.ffi`/`@Extern`/`@Link` (`[pure]`).

## Installation

```toml
[dependencies]
"lin-community/tls" = "0.5.5"
```

Requires Lin `>=0.22.0` (verified on Lin `0.22.0`).

## Features

- **TLS 1.3 Cipher Suites (RFC 8446)**:
  - `TLS_AES_128_GCM_SHA256` (`0x1301`)
  - `TLS_AES_256_GCM_SHA384` (`0x1302`)
  - `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)
- **Key Exchange Groups**:
  - `X25519MLKEM768` (`0x11ec`, IETF `draft-ietf-tls-ecdhe-mlkem` post-quantum hybrid combining FIPS 203 ML-KEM-768 + RFC 7748 X25519)
  - `X25519` (`0x001d`, RFC 7748)
  - Full `HelloRetryRequest` (HRR) negotiation support on both client and server
- **Certificate & Signature Verification**:
  - PEM bundle decoder & ASN.1 DER X.509 v3 parser (TBS, serial, issuer/subject CN, UTCTime/GeneralizedTime validity, SPKI, SAN DNS/IP, BasicConstraints including pathLenConstraint, KeyUsage, ExtKeyUsage)
  - RFC 6125 exact and single-label wildcard (`*.example.com`) hostname matching
  - Ed25519 (`0x0807`), ECDSA P-256 (`0x0403`), RSA-PSS (`0x0804`/`0x0805`/`0x0806`), and RSA-PKCS#1 v1.5 chain verification
  - Default leaf checks: `ExtendedKeyUsage` must permit `serverAuth` (or `anyExtendedKeyUsage`) when EKU is present, and `KeyUsage` must permit `digitalSignature` when KeyUsage is present; CA issuers must permit `keyCertSign` when KeyUsage is present; `pathLenConstraint` is enforced. Use `X509VerifyOptions` with `skipServerAuthEku`/`skipKeyUsage` via `VerifyCertificateChainWithOptions` when a non-TLS use case needs to relax them
  - Automatic system CA trust bundle loading (Linux distro paths, macOS `/etc/ssl/cert.pem` and Homebrew OpenSSL paths, BSD paths), custom root CA PEM bundles, or explicit `insecureSkipVerify` for local development
- **Mutual TLS (mTLS, RFC 8446 `CertificateRequest` / `CertificateVerify`)**:
  - Client side: set `clientCertPem` and `clientKeyPem` on `TlsClientConfig` (Ed25519, ECDSA P-256, or RSA) — validated upfront and fail-closed on half-configuration or key/certificate mismatch, with private key zeroization on return
  - Server side: set `requireClientAuth = true` and `clientRootCaPem` on `TlsServerConfig` to emit `CertificateRequest` and strictly verify client certificate chains and `CertificateVerify` (fail-closed)
- **Record & Crypto Performance**:
  - Reuses per-record AEAD cipher and scratch buffers and pins RSA Montgomery limbs to reduce hot-path allocations
- **Pure-Lin HTTPS/1.1 Client**:
  - `HttpsGet`, `HttpsGetWithConfig`, `HttpsPost`, `HttpsPostWithConfig`, `HttpsRequest`
  - `Content-Length` and `Transfer-Encoding: chunked` decoding, custom headers, ALPN negotiation, zero subprocesses
- **Live Stream Timeouts (`TlsStream`)**:
  - `SetReadTimeout(timeout: time.Duration)` and `SetWriteTimeout(timeout: time.Duration)` update the underlying TCP socket immediately after connect/handshake (no reconnect required) and persist the requested value on the stream for future reconnect/upgrade flows
  - `Duration.Zero()` or a negative duration disables the timeout (same semantics as `std.net.TcpStream`); a timed-out read returns `.Err` without closing the stream, while a timed-out write may leave a TLS record partially sent and should be followed by `Close()` and reconnect
- **Pluggable `std.http.Transport` Adapter (`TlsHttpTransport`)**:
  - Implements `http.Transport.RoundTrip(var self, req: http.Request) -> http.Response ! http.HttpError`
  - Supports explicit `http://` (plain TCP) and `https://` (pure-Lin TLS 1.3 with default certificate + hostname verification, custom CA PEM via `tlsConfig.AddRootCaPem` or `rootCaPem`)
  - Hard caps: response headers are limited to 64 KiB and response bodies to `opts.maxBodyBytes` (clamped to the 64 MiB library maximum)
  - Never downgrades an `https://` request to plaintext; bad certificate, hostname mismatch, or plaintext peer returns `.Err(HttpError)`

## Quick Start

### HTTPS Client

```lin
import tls

let resp = try tls.HttpsGet("https://example.com/")
Println("Status: " + I64ToString(resp.statusCode))
Println("Cipher: " + resp.cipherSuite.Name())
Println("Group:  " + resp.negotiatedGroup.Name())
Println(resp.BodyString())
```

### Using `TlsHttpTransport` (`std.http.Transport`)

```lin
import std.http
import tls

var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem) // optional custom root CA PEM bundle
var tr = tls.TlsHttpTransport{ tlsConfig: tlsCfg }
let resp = try tr.RoundTrip(http.Request.New("GET", "https://example.com/"))
Println("Status: " + I64ToString(resp.status))
Println(resp.body)
```

`TlsHttpTransport` fields are optional and default to strict verification:
`opts: http.ClientOptions = http.ClientOptions{}` and `tlsConfig: tls.TlsConfig = tls.TlsClientConfig.Default()`.
`http://` URLs are sent over plain TCP only when explicitly requested; `https://` URLs always perform a TLS 1.3 handshake (IPv4, hostname, and `[::1]` IPv6 targets supported).

### TLS 1.3 Client & Server

```lin
import std.net
import tls

// Server with self-signed Ed25519 certificate (or TlsServerConfig.FromEd25519Pem)
var srvCfg = try tls.TlsServerConfig.SelfSignedEd25519("localhost", ["localhost"], ["127.0.0.1"])
srvCfg.alpnProtocols = ["http/1.1"]

var listener = try net.TcpListener.Listen(net.SocketAddr.New(net.IpAddr.LocalhostV4(), 8443u16))
let tcp = try listener.Accept()
var srv = try tls.TlsServer.Accept(tcp, srvCfg)
defer { srv.Close() }

// Client connecting with custom root CA
var cliCfg = tls.TlsClientConfig.Default()
try cliCfg.AddRootCaPem(caPem)
cliCfg.alpnProtocols = ["http/1.1"]

var cli = try tls.TlsClient.Connect("localhost", 8443, cliCfg)
defer { cli.Close() }
try cli.WriteString("hello over TLS 1.3!")
```

### Live Stream Timeouts

```lin
import std.time

var stream = try tls.TlsClient.Connect("localhost", 8443, cfg)
stream.SetReadTimeout(time.Duration.FromMillis(250))
stream.SetWriteTimeout(time.Duration.FromSeconds(5))
// Disable timeouts again:
stream.SetReadTimeout(time.Duration.Zero())
```

`SetReadTimeout`/`SetWriteTimeout` apply per underlying TCP read/write operation. Positive durations impose a per-operation timeout; zero or negative values disable it. Values are normalized to nanoseconds on the stream (`<= 0` stored as `0`), applied live to the established socket, and retained for reconnect/upgrade flows. After `Close()` the setters remain safe and only update the stored value without performing I/O.

## Known Limitations

- **TLS 1.3 only**: TLS 1.2 and earlier protocol versions, renegotiation, and legacy cipher suites are not supported.
- **Server signing keys**: `TlsServer` supports Ed25519 (`0x0807`) and ECDSA P-256 (`0x0403`) signing keys (`FromPem`, `FromEd25519Pem`, `FromEcdsaP256Pem`, `SelfSignedEd25519`, `SelfSignedEcdsaP256`, `SelfSignedDual` with dynamic selection by client `signature_algorithms`). RSA server signing keys are not yet supported; RSA-PSS and RSA-PKCS#1 v1.5 are supported on the client side for verifying peer certificates and `CertificateVerify`.
- **ALPN / HTTP**: ALPN protocol negotiation is implemented (`h2`, `http/1.1`, etc.), but the built-in `HttpsGet`/`HttpsPost` HTTP client speaks HTTP/1.1 only and does not implement HTTP/2 framing or HPACK. The client rejects a ServerHello selecting a cipher suite it did not offer (downgrade detection) and rejects any EncryptedExtensions ALPN selection that was not offered (an absent ALPN extension is accepted as `""`).
- **Live timeout semantics**: `TlsClientConfig.readTimeoutMs`/`writeTimeoutMs` remain the per-connection defaults applied before the handshake; `SetReadTimeout`/`SetWriteTimeout` override them live on the established stream. Timeouts apply per TCP read/write operation (not as a whole-operation deadline across multi-record reads/writes). A read timeout returns `.Err("tls: tcp read failed: ...")` without closing the stream, so subsequent reads can continue once data arrives; a write timeout may leave a TLS record partially written, so callers should close and reconnect after a write timeout.
- **EOF / truncation handling**: Only a TLS `close_notify` alert is treated as clean EOF (returning an empty read). An abrupt TCP close or truncated record returns an error to callers rather than silently looking like end-of-stream.
- **System root stores (Windows)**: `LoadSystemRootCas` reads PEM bundles from common Unix/macOS paths. Windows CryptoAPI/registry certificate stores are not PEM files and are not auto-loaded; call `TlsClientConfig.AddRootCaPem` with an exported PEM bundle on Windows.
- **Session resumption**: No PSK / session ticket resumption, 0-RTT early data, post-handshake client authentication (`CertificateRequest`), or token binding.
- **Standard-library crypto (`std.crypto` / `std.encoding`) + `lin-community/pqc`**: Since `0.5.0`, `tls` has zero dependency on `lin-community/crypto`. SHA-256/384/512, HMAC, HKDF, RFC 8446 AES-128/256-GCM (`AesGcmCipher`), ChaCha20-Poly1305, X25519, and Ed25519 delegate directly to hardware-accelerated `std.crypto`, and hex codecs delegate to `std.encoding`. FIPS 202 SHA-3/SHAKE/Keccak sponge and FIPS 203 ML-KEM-512/768/1024 delegate to `lin-community/pqc` through preserved public wrappers (`sha3_wrapper.lin`, `mlkem.lin`). TLS-specific pieces remain internal: P-256/RSA verification (`p256_rsa.lin`), `BigUint` and endian/byte helpers (`bytes.lin`), and the X25519MLKEM768 hybrid glue (`mlkem.lin`).

## Interoperability & Testing

Run the offline unit + loopback test suite:

```sh
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache .
lin test --no-cache --opt speed .
lin test --no-cache --race .
lin test --no-cache --ubsan .
lin bench --opt speed --time 100ms --samples 3 .
```

Optional live interop tests against external TLS 1.3 peers (OpenSSL 3, nginx, etc.) are guarded by environment variables (`LIN_TLS_TEST_HOST`, `LIN_TLS_TEST_PORT`, `LIN_TLS_TEST_SNI`, `LIN_TLS_TEST_CA`, `LIN_TLS_SERVER_PORT`).

## Performance Baselines

Measured on `aarch64-macos` (Lin `0.22.0`) via `lin bench --opt speed --time 100ms --samples 3 .`:

| Benchmark | Median | Throughput | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: |
| `BenchAes128GcmSeal_1KB` | 2.2 us | 440.5 MB/s | 1.3 KB | 2 |
| `BenchAes256GcmSeal_1KB` | 2.5 us | 385.2 MB/s | 1.3 KB | 2 |
| `BenchChaCha20Poly1305Seal_1KB` | 5.4 us | 180.1 MB/s | 1.3 KB | 2 |
| `BenchSha256_64KB` | 20.0 us | 3.05 GB/s | 105 B | 3 |
| `BenchSha384_64KB` | 573.9 us | 108.9 MB/s | 0 B | 0 |
| `BenchX25519Base` | 275.9 us | - | 0 B | 0 |
| `BenchEd25519Sign` | 240.5 us | - | 0 B | 0 |
| `BenchEcdsaP256VerifySha256` | 1.8 ms | - | 0 B | 0 |
| `BenchRsaPssVerifySha256` | 37.9 us | - | 192 B | 3 |
| `BenchRecordRoundTrip_1KB` | 3.2 us | 304.5 MB/s | 4.0 KB | 9 |
| `BenchRecordRoundTrip_16KB` | 11.7 us | 1.31 GB/s | 48.3 KB | 9 |
| `BenchRecordEncrypt_16KB` | 6.4 us | 2.39 GB/s | 16.1 KB | 3 |
| `BenchHmacSha256_1KB` | 1.3 us | 764.7 MB/s | 82 B | 2 |
| `BenchHkdfExpandSha256_32B` | 1.5 us | - | 82 B | 2 |
| `BenchLoopbackTls13Throughput1MB` | 1.3 ms | 767.0 MB/s | 1.0 MB | 199 |
| `BenchBuildClientHelloPq` | 1.6 us | - | 1.5 KB | 2 |
| `BenchTranscriptUpdate` | 43.2 us | 90.4 MB/s | 257 B | 2 |
| `BenchRsaPkcs1v15VerifySha256` | 36.6 us | - | 173 B | 3 |

> Shared-host loopback throughput varies with scheduler load; values are representative medians, not hard targets.

## License

Apache-2.0 — see [LICENSE](LICENSE).
