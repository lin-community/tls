# tls

[English](README.md) | 简体中文

纯 Lin 实现的 **RFC 8446 TLS 1.3** 客户端与服务端、双向认证（**mTLS**）、X.509 v3 证书校验器、**X25519MLKEM768** 抗量子混合密钥交换，以及原生 **HTTPS/1.1** 客户端 —— 基于硬件加速的 `std.crypto` / `std.encoding` 与 `lin-community/pqc`，非测试源码零 `std.ffi`/`@Extern`/`@Link`（`[pure]`）。

## 安装

```toml
[dependencies]
"lin-community/tls" = "0.5.5"
```

需要 Lin `>=0.22.0`（已在 Lin `0.22.0` 验证）。

## 特性

- **TLS 1.3 密码套件（RFC 8446）**：
  - `TLS_AES_128_GCM_SHA256`（`0x1301`）
  - `TLS_AES_256_GCM_SHA384`（`0x1302`）
  - `TLS_CHACHA20_POLY1305_SHA256`（`0x1303`）
- **密钥交换群**：
  - `X25519MLKEM768`（`0x11ec`，IETF `draft-ietf-tls-ecdhe-mlkem` 抗量子混合：FIPS 203 ML-KEM-768 + RFC 7748 X25519）
  - `X25519`（`0x001d`，RFC 7748）
  - 客户端与服务端均完整支持 `HelloRetryRequest`（HRR）协商
- **证书与签名校验**：
  - PEM 证书束解码器与 ASN.1 DER X.509 v3 解析器（TBS、序列号、颁发者/主体 CN、UTCTime/GeneralizedTime 有效期、SPKI、SAN DNS/IP、BasicConstraints 路径长度约束、KeyUsage、ExtKeyUsage）
  - RFC 6125 精确匹配与单标签通配符（`*.example.com`）主机名校验
  - Ed25519（`0x0807`）、ECDSA P-256（`0x0403`）、RSA-PSS（`0x0804`/`0x0805`/`0x0806`）与 RSA-PKCS#1 v1.5 证书链校验
  - 默认叶证书检查：存在 EKU 时必须允许 `serverAuth`（或 `anyExtendedKeyUsage`）；存在 KeyUsage 时必须允许 `digitalSignature`；CA 颁发者存在 KeyUsage 时必须允许 `keyCertSign`；强制校验 `pathLenConstraint`。非 TLS 用途如需放宽，可通过 `VerifyCertificateChainWithOptions` 的 `X509VerifyOptions`（`skipServerAuthEku`/`skipKeyUsage`）实现
  - 自动加载系统 CA 信任束（Linux 发行版路径、macOS `/etc/ssl/cert.pem` 与 Homebrew OpenSSL 路径、BSD 路径）、自定义根 CA PEM 束，或本地开发显式 `insecureSkipVerify`
- **双向认证（mTLS，RFC 8446 `CertificateRequest` / `CertificateVerify`）**：
  - 客户端：在 `TlsClientConfig` 上配置 `clientCertPem` 与 `clientKeyPem`（支持 Ed25519、ECDSA P-256 或 RSA）—— 握手前预检，半配置或证书/私钥不匹配直接 fail-closed，返回前自动清零私钥
  - 服务端：在 `TlsServerConfig` 上设置 `requireClientAuth = true` 并提供 `clientRootCaPem`，下发 `CertificateRequest` 并严格校验客户端证书链与 `CertificateVerify`（fail-closed）
- **记录层与密码学性能**：
  - 复用每记录 AEAD 密码器与 scratch 缓冲区，并钉扎 RSA Montgomery limb 以降低热路径分配
- **纯 Lin HTTPS/1.1 客户端**：
  - `HttpsGet`、`HttpsGetWithConfig`、`HttpsPost`、`HttpsPostWithConfig`、`HttpsRequest`
  - 支持 `Content-Length` 与 `Transfer-Encoding: chunked` 解码、自定义请求头、ALPN 协商，零子进程
- **建连后实时流超时（`TlsStream`）**：
  - `SetReadTimeout(timeout: time.Duration)` 与 `SetWriteTimeout(timeout: time.Duration)` 在建连/握手后立即更新底层 TCP socket 超时（无需重连），并在流上持久保存请求值以供后续重连/升级流程使用
  - `Duration.Zero()` 或负值禁用超时（与 `std.net.TcpStream` 语义一致）；读超时返回 `.Err` 但不会关闭流，写超时可能导致 TLS 记录只发送了一部分，调用方应 `Close()` 后重连
- **可插拔 `std.http.Transport` 适配器（`TlsHttpTransport`）**：
  - 实现 `http.Transport.RoundTrip(var self, req: http.Request) -> http.Response ! http.HttpError`
  - 支持显式 `http://`（明文 TCP）与 `https://`（纯 Lin TLS 1.3，默认校验证书与主机名，可通过 `tlsConfig.AddRootCaPem` 或 `rootCaPem` 配置自定义 CA PEM）
  - 硬上限：响应头不超过 64 KiB，响应体不超过 `opts.maxBodyBytes`（并钳制到库最大 64 MiB）
  - 绝不将 `https://` 降级为明文；证书错误、主机名不匹配或明文对端返回 `.Err(HttpError)`

## 快速开始

### HTTPS 客户端

```lin
import tls

let resp = try tls.HttpsGet("https://example.com/")
Println("Status: " + I64ToString(resp.statusCode))
Println("Cipher: " + resp.cipherSuite.Name())
Println("Group:  " + resp.negotiatedGroup.Name())
Println(resp.BodyString())
```

### 使用 `TlsHttpTransport`（`std.http.Transport`）

```lin
import std.http
import tls

var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem) // 可选：自定义根 CA PEM 束
var tr = tls.TlsHttpTransport{ tlsConfig: tlsCfg }
let resp = try tr.RoundTrip(http.Request.New("GET", "https://example.com/"))
Println("Status: " + I64ToString(resp.status))
Println(resp.body)
```

`TlsHttpTransport` 字段均可选，默认严格校验：
`opts: http.ClientOptions = http.ClientOptions{}` 与 `tlsConfig: tls.TlsConfig = tls.TlsClientConfig.Default()`。
仅当显式指定时才通过明文 TCP 发送 `http://`；`https://` 始终执行 TLS 1.3 握手（支持 IPv4、主机名与 `[::1]` IPv6 目标）。

### TLS 1.3 客户端与服务端

```lin
import std.net
import tls

// 使用自签名 Ed25519 证书的服务端（或 TlsServerConfig.FromEd25519Pem）
var srvCfg = try tls.TlsServerConfig.SelfSignedEd25519("localhost", ["localhost"], ["127.0.0.1"])
srvCfg.alpnProtocols = ["http/1.1"]

var listener = try net.TcpListener.Listen(net.SocketAddr.New(net.IpAddr.LocalhostV4(), 8443u16))
let tcp = try listener.Accept()
var srv = try tls.TlsServer.Accept(tcp, srvCfg)
defer { srv.Close() }

// 使用自定义根 CA 连接的客户端
var cliCfg = tls.TlsClientConfig.Default()
try cliCfg.AddRootCaPem(caPem)
cliCfg.alpnProtocols = ["http/1.1"]

var cli = try tls.TlsClient.Connect("localhost", 8443, cliCfg)
defer { cli.Close() }
try cli.WriteString("hello over TLS 1.3!")
```

### 建连后实时超时

```lin
import std.time

var stream = try tls.TlsClient.Connect("localhost", 8443, cfg)
stream.SetReadTimeout(time.Duration.FromMillis(250))
stream.SetWriteTimeout(time.Duration.FromSeconds(5))
// 再次禁用超时：
stream.SetReadTimeout(time.Duration.Zero())
```

`SetReadTimeout`/`SetWriteTimeout` 作用于底层每次 TCP 读/写操作。正时长设置单次操作超时；零或负值禁用超时。超时值在流上按纳秒归一化保存（`<= 0` 存为 `0`），实时应用到已建立的 socket，并保留以供重连/升级流程使用。`Close()` 后调用这两个 setter 仍然安全：只更新已保存的值，不执行任何 I/O，也不会 panic。

## 已知限制

- **仅支持 TLS 1.3**：不支持 TLS 1.2 及更早协议版本、重协商和旧版密码套件。
- **服务端签名密钥**：`TlsServer` 支持 Ed25519（`0x0807`）与 ECDSA P-256（`0x0403`）签名密钥（`FromPem`、`FromEd25519Pem`、`FromEcdsaP256Pem`、`SelfSignedEd25519`、`SelfSignedEcdsaP256`、`SelfSignedDual` 双证书动态选择）。服务端暂不支持 RSA 私钥签名；客户端侧完整支持 RSA-PSS 与 RSA-PKCS#1 v1.5 证书链及 `CertificateVerify` 校验。
- **ALPN / HTTP**：已实现 ALPN 协议协商（`h2`、`http/1.1` 等），但内置 `HttpsGet`/`HttpsPost` HTTP 客户端仅支持 HTTP/1.1，不实现 HTTP/2 帧与 HPACK。客户端会拒绝 ServerHello 选择未提供的密码套件（降级检测），也会拒绝 EncryptedExtensions 选择未提供的 ALPN（缺少 ALPN 扩展时接受为 `""`）。
- **实时超时语义**：`TlsClientConfig.readTimeoutMs`/`writeTimeoutMs` 仍是握手前应用的每连接默认值；`SetReadTimeout`/`SetWriteTimeout` 在已建立的流上实时覆盖它们。超时按每次 TCP 读/写操作生效（不是跨多记录读写的整体截止时间）。读超时返回 `.Err("tls: tcp read failed: ...")` 且不关闭流，后续数据到达后可继续读取；写超时可能使一条 TLS 记录只写出一部分，调用方应在写超时后关闭并重连。
- **EOF / 截断处理**：只有 TLS `close_notify` alert 才视为干净 EOF（返回空读结果）。对端突然 TCP 关闭或记录截断会返回错误，而不是静默表现为流结束。
- **系统根证书存储（Windows）**：`LoadSystemRootCas` 从常见 Unix/macOS 路径读取 PEM 束。Windows CryptoAPI/注册表证书存储不是 PEM 文件，不会自动加载；在 Windows 上请通过 `TlsClientConfig.AddRootCaPem` 传入导出的 PEM 束。
- **会话恢复**：不支持 PSK / session ticket 恢复、0-RTT 早期数据、握手后客户端认证（`CertificateRequest`）或 token binding。
- **标准库密码原语（`std.crypto` / `std.encoding`）与 `lin-community/pqc`**：自 `0.5.0` 起彻底移除对 `lin-community/crypto` 的依赖；SHA-256/384/512、HMAC、HKDF、RFC 8446 AES-128/256-GCM（`AesGcmCipher`）、ChaCha20-Poly1305、X25519 与 Ed25519 统一委托给硬件加速的 `std.crypto`，十六进制编解码委托给 `std.encoding`。FIPS 202 SHA-3/SHAKE/Keccak sponge 与 FIPS 203 ML-KEM-512/768/1024 通过保留的公开包装（`sha3_wrapper.lin`、`mlkem.lin`）委托给 `lin-community/pqc`。TLS 特有部分保留在包内：P-256/RSA 校验（`p256_rsa.lin`）、`BigUint` 与字节序/字节辅助（`bytes.lin`），以及 X25519MLKEM768 混合胶水（`mlkem.lin`）。

## 互操作与测试

运行离线单元测试 + 回环测试套件：

```sh
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache .
lin test --no-cache --opt speed .
lin test --no-cache --race .
lin test --no-cache --ubsan .
lin bench --opt speed --time 100ms --samples 3 .
```

可选的外部 TLS 1.3 对端（OpenSSL 3、nginx 等）在线互操作测试由环境变量控制（`LIN_TLS_TEST_HOST`、`LIN_TLS_TEST_PORT`、`LIN_TLS_TEST_SNI`、`LIN_TLS_TEST_CA`、`LIN_TLS_SERVER_PORT`）。

## 性能基线

以下为 `aarch64-macos`（Lin `0.22.0`）上通过 `lin bench --opt speed --time 100ms --samples 3 .` 实测的基线数据：

| 基准测试 | 中位数 | 吞吐 | B/op | allocs/op |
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

> 共享主机上的回环吞吐会受调度负载影响；以上为代表性中位数，并非硬性指标。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE)。
