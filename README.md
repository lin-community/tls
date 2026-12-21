# tls

Pure-Lin **RFC 8446 TLS 1.3** client, server, X.509 v3 certificate verifier, **X25519MLKEM768** post-quantum hybrid key exchange, and native **HTTPS/1.1** client — cryptographic primitives are shared with `lin-community/crypto` 0.1.3 and `lin-community/pqc` 0.1.0, with zero `std.ffi`/`@Extern`/`@Link` (`[pure]`).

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
- **Pure-Lin HTTPS/1.1 Client**:
  - `HttpsGet`, `HttpsGetWithConfig`, `HttpsPost`, `HttpsPostWithConfig`, `HttpsRequest`
  - `Content-Length` and `Transfer-Encoding: chunked` decoding, custom headers, ALPN negotiation, zero subprocesses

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

### TLS 1.3 Client & Server

```lin
import std.net
import tls

// Server with self-signed Ed25519 certificate (or TlsServerConfig.FromEd25519Pem)
var srvCfg = try tls.TlsServerConfig.SelfSignedEd25519("localhost", ["localhost"], ["127.0.0.1"])
srvCfg.alpnProtocols = ["http/1.1"]

var listener = try net.TcpListener.Listen("127.0.0.1", 8443)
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

## Known Limitations

- **TLS 1.3 only**: TLS 1.2 and earlier protocol versions, renegotiation, and legacy cipher suites are not supported.
- **Server signing keys (TL-1)**: `TlsServer` currently signs `CertificateVerify` only with Ed25519 (`TlsServerConfig.ed25519Seed` / `FromEd25519Pem` / `SelfSignedEd25519`). ECDSA P-256 and RSA-PSS are supported for **client-side verification** of peer certificates and `CertificateVerify` messages, but the server does not yet expose RSA-PSS or ECDSA P-256 signing keys; public CA-issued RSA/ECDSA server certificates cannot yet be used with the built-in server. Use Ed25519 server certificates (or terminate TLS with a reverse proxy and use this package as a TLS 1.3 client).
- **ALPN / HTTP**: ALPN protocol negotiation is implemented (`h2`, `http/1.1`, etc.), but the built-in `HttpsGet`/`HttpsPost` HTTP client speaks HTTP/1.1 only and does not implement HTTP/2 framing or HPACK. The client rejects a ServerHello selecting a cipher suite it did not offer (downgrade detection), and when ALPN was requested it rejects an EncryptedExtensions response that omits ALPN or selects an unoffered protocol.
- **EOF / truncation handling**: Only a TLS `close_notify` alert is treated as clean EOF (returning an empty read). An abrupt TCP close or truncated record returns an error to callers rather than silently looking like end-of-stream.
- **System root stores (Windows)**: `LoadSystemRootCas` reads PEM bundles from common Unix/macOS paths. Windows CryptoAPI/registry certificate stores are not PEM files and are not auto-loaded; call `TlsClientConfig.AddRootCaPem` with an exported PEM bundle on Windows.
- **Session resumption**: No PSK / session ticket resumption, 0-RTT early data, post-handshake client authentication (`CertificateRequest`), or token binding.
- **Shared primitives via `lin-community/crypto` 0.1.3 and `lin-community/pqc` 0.1.0**: SHA-256/384/512 (including streaming transcript hashing), HMAC-SHA256/384, HKDF-SHA256/384, AES-128/256-GCM (reusable `AesGcmCipher`), ChaCha20-Poly1305, X25519, and Ed25519 (strict verification) delegate to `lin-community/crypto` 0.1.3. FIPS 202 SHA-3/SHAKE/Keccak sponge and FIPS 203 ML-KEM-512/768/1024 delegate to `lin-community/pqc` 0.1.0 through preserved public wrappers (`sha3_wrapper.lin`, `mlkem.lin`) so existing `tls.KeccakSponge`/`Sha3_*`/`Shake*`/`MlKem*` callers keep working. TLS-specific pieces remain internal: P-256/RSA verification (`p256_rsa.lin`), `BigUint` and endian/byte helpers (`bytes.lin`), and the X25519MLKEM768 hybrid glue (`mlkem.lin`) combining `pqc` ML-KEM-768 with local X25519.

## Interoperability & Testing

Run the offline unit + loopback test suite:

```sh
lin fmt --check
lin check --deny-warnings
lin test --no-cache
```

Optional live interop tests against external TLS 1.3 peers (OpenSSL 3, nginx, etc.) are guarded by environment variables (`LIN_TLS_TEST_HOST`, `LIN_TLS_TEST_PORT`, `LIN_TLS_TEST_SNI`, `LIN_TLS_TEST_CA`, `LIN_TLS_SERVER_PORT`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
