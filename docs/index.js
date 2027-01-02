(() => {
  "use strict";

  const root = document.documentElement;
  const isZh = root.dataset.defaultLang === "zh" || root.lang.toLowerCase().startsWith("zh");
  const $ = (id) => document.getElementById(id);

  // Theme toggle (localStorage['lin-doc-theme'])
  const themeBtn = $("themeBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem("lin-doc-theme", next); } catch {}
    });
  }

  // Mobile nav toggle
  const menuBtn = $("menuBtn");
  const mainNav = $("mainNav");
  if (menuBtn && mainNav) {
    menuBtn.addEventListener("click", () => {
      const open = !mainNav.classList.contains("open");
      mainNav.classList.toggle("open", open);
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    mainNav.querySelectorAll("a").forEach((a) =>
      a.addEventListener("click", () => {
        mainNav.classList.remove("open");
        menuBtn.setAttribute("aria-expanded", "false");
      })
    );
  }

  // Clipboard copy
  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    if (!btn) return;
    btn.classList.add("copied");
    const lbl = btn.querySelector("[data-copy-label]");
    const orig = lbl ? lbl.textContent : null;
    if (lbl) lbl.textContent = isZh ? "已复制" : "Copied";
    setTimeout(() => {
      btn.classList.remove("copied");
      if (lbl && orig !== null) lbl.textContent = orig;
    }, 1500);
  }

  document.querySelectorAll("[data-copy]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const text = btn.getAttribute("data-copy") || "";
      if (text) copyText(text, btn);
    })
  );

  // Hero code tabs
  const heroCode = $("heroCode");
  const heroCopyBtn = $("heroCopyBtn");
  const heroFootTag = $("heroFootTag");
  const heroTabs = document.querySelectorAll("[data-hero-tab]");

  if (heroCode && heroTabs.length) {
    const snippets = {
      https: {
        tag: isZh ? "原生 HTTPS/1.1 · 自动系统 CA + X25519MLKEM768" : "Native HTTPS/1.1 · System CA + X25519MLKEM768",
        code: `import tls

let resp = try tls.HttpsGet("https://example.com/")
Println("Status: " + I64ToString(resp.statusCode))
Println("Cipher: " + resp.cipherSuite.Name())
Println("Group:  " + resp.negotiatedGroup.Name())
Println(resp.BodyString())`
      },
      server: {
        tag: isZh ? "TLS 1.3 服务端与客户端 · Ed25519 / ECDSA P-256 双证书" : "TLS 1.3 Server & Client · Ed25519 / ECDSA P-256",
        code: `import std.net
import tls

var srvCfg = try tls.TlsServerConfig.SelfSignedDual("localhost", ["localhost"], ["127.0.0.1"])
srvCfg.alpnProtocols = ["http/1.1"]

var listener = try net.TcpListener.Listen(net.SocketAddr.New(net.IpAddr.LocalhostV4(), 8443u16))
let tcp = try listener.Accept()
var srv = try tls.TlsServer.Accept(tcp, srvCfg)
defer { srv.Close() }

var cliCfg = tls.TlsClientConfig.Default()
try cliCfg.AddRootCaPem(caPem)
cliCfg.alpnProtocols = ["http/1.1"]
var cli = try tls.TlsClient.Connect("localhost", 8443, cliCfg)
defer { cli.Close() }
try cli.WriteString("hello over TLS 1.3!")`
      },
      transport: {
        tag: isZh ? "std.http.Transport 插件 · 永不将 https:// 降级明文" : "std.http.Transport Adapter · Never Downgrades https://",
        code: `import std.http
import tls

var tlsCfg = tls.TlsClientConfig.Default()
try tlsCfg.AddRootCaPem(caPem)
var tr = tls.TlsHttpTransport{ tlsConfig: tlsCfg }
let resp = try tr.RoundTrip(http.Request.New("GET", "https://example.com/"))
Println("Status: " + I64ToString(resp.status))
Println(resp.body)`
      },
      timeouts: {
        tag: isZh ? "TlsStream 建连后实时超时 · 无需重连" : "Live TlsStream Timeouts · No Reconnect Required",
        code: `import std.time
import tls

var stream = try tls.TlsClient.Connect("localhost", 8443, cfg)
defer { stream.Close() }
stream.SetReadTimeout(time.Duration.FromMillis(250))
stream.SetWriteTimeout(time.Duration.FromSeconds(5))
stream.SetReadTimeout(time.Duration.Zero())`
      }
    };

    function setHeroTab(key) {
      const item = snippets[key] || snippets.https;
      heroTabs.forEach((b) => {
        const active = b.getAttribute("data-hero-tab") === key;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      (heroCode.querySelector("code") || heroCode).textContent = item.code;
      if (heroCopyBtn) heroCopyBtn.setAttribute("data-copy", item.code);
      if (heroFootTag) heroFootTag.textContent = item.tag;
    }

    heroTabs.forEach((b) => b.addEventListener("click", () => setHeroTab(b.getAttribute("data-hero-tab") || "https")));
    setHeroTab("https");
  }

  // Interactive TLS 1.3 Cipher Suite, Hybrid PQ & Downgrade-Guard Inspector
  const flowEl = $("tlsFlow");
  const verdictEl = $("tlsVerdict");
  const configCodeEl = $("tlsInspectorCode");
  if (!flowEl || !verdictEl || !configCodeEl) return;

  const state = { group: "pq", suite: "aes128", mtls: false, alpn: "http/1.1", probe: "none" };
  const groups = {
    pq: {
      name: "X25519MLKEM768", code: "0x11ec",
      cBytes: "1,216 B", cSub: "ML-KEM-768 ek (1184 B) || X25519 pub (32 B)",
      sBytes: "1,120 B", sSub: "ML-KEM-768 ct (1088 B) || X25519 pub (32 B)",
      kBytes: "64 B", kSub: "ML-KEM-768 ss (32 B) || X25519 ss (32 B)",
      bench: "BenchBuildClientHelloPq: 1.6 us (2 allocs)"
    },
    x25519: {
      name: "X25519", code: "0x001d",
      cBytes: "32 B", cSub: "RFC 7748 Montgomery u-coordinate (32 B)",
      sBytes: "32 B", sSub: "RFC 7748 Montgomery u-coordinate (32 B)",
      kBytes: "32 B", kSub: "ECDH shared secret (rejects all-zero)",
      bench: "BenchX25519Base: 275.9 us (0 allocs)"
    }
  };
  const suites = {
    aes128: {
      enumName: ".TlsAes128GcmSha256", iana: "TLS_AES_128_GCM_SHA256", code: "0x1301",
      keyIv: "16 B key / 12 B IV / 16 B tag", hash: "SHA-256 (3.05 GB/s @ 64 KB)",
      bench: "BenchAes128GcmSeal_1KB: 440.5 MB/s (2.2 us) · 16 KB Record Encrypt: 2.39 GB/s (6.4 us)"
    },
    aes256: {
      enumName: ".TlsAes256GcmSha384", iana: "TLS_AES_256_GCM_SHA384", code: "0x1302",
      keyIv: "32 B key / 12 B IV / 16 B tag", hash: "SHA-384 (108.9 MB/s @ 64 KB)",
      bench: "BenchAes256GcmSeal_1KB: 385.2 MB/s (2.5 us) · Loopback 1 MB: 767.0 MB/s (1.3 ms)"
    },
    chacha: {
      enumName: ".TlsChacha20Poly1305Sha256", iana: "TLS_CHACHA20_POLY1305_SHA256", code: "0x1303",
      keyIv: "32 B key / 12 B IV / 16 B tag", hash: "SHA-256 (3.05 GB/s @ 64 KB)",
      bench: "BenchChaCha20Poly1305Seal_1KB: 180.1 MB/s (5.4 us) · 16 KB RoundTrip: 1.31 GB/s (11.7 us)"
    }
  };

  function render() {
    const g = groups[state.group];
    const s = suites[state.suite];
    $("wireClientShare").textContent = g.cBytes;
    $("wireClientSub").textContent = g.cSub;
    $("wireServerShare").textContent = g.sBytes;
    $("wireServerSub").textContent = g.sSub;
    $("wireSharedSecret").textContent = g.kBytes;
    $("wireSecretSub").textContent = `${g.kSub} · ${s.keyIv}`;
    const benchEl = $("wireBench");
    if (benchEl) benchEl.textContent = `${s.bench} · ${g.bench}`;

    const steps = [{
      dir: "C -> S",
      msg: `ClientHello: supported_versions=0x0304, group=${g.name} (${g.code}), cipher=${s.iana} (${s.code})${state.alpn ? `, ALPN=[${state.alpn}]` : ""}`,
      meta: `key_share ${g.cBytes}`,
      alert: false
    }];

    if (state.probe === "downgrade12" || state.probe === "downgrade11") {
      const is12 = state.probe === "downgrade12";
      const hex = is12 ? "44 4f 57 4e 47 52 44 01 (\"DOWNGRD\\x01\")" : "44 4f 57 4e 47 52 44 00 (\"DOWNGRD\\x00\")";
      steps.push(
        { dir: "S -> C", msg: `ServerHello.random[24..32] == ${hex}`, meta: "RFC 8446 §4.1.3", alert: true },
        { dir: "ABORT", msg: "HasTlsDowngradeSentinel() == true -> .Err(\"tls: illegal_parameter: ServerHello contains TLS 1.2/1.1 downgrade sentinel\")", meta: "fail-closed", alert: true }
      );
      verdictEl.className = "verdict-banner fail";
      verdictEl.textContent = isZh
        ? `降级拦截触发（Fail-Closed）：检测到 RFC 8446 §4.1.3 ${is12 ? "TLS 1.2 (DOWNGRD\\x01)" : "TLS <=1.1 (DOWNGRD\\x00)"} 哨兵，立即中止握手。`
        : `Downgrade Guard Triggered (Fail-Closed): Detected RFC 8446 §4.1.3 ${is12 ? "TLS 1.2 (DOWNGRD\\x01)" : "TLS <=1.1 (DOWNGRD\\x00)"} sentinel and aborted.`;
    } else if (state.probe === "unoffered") {
      steps.push(
        { dir: "S -> C", msg: isZh ? "ServerHello 返回未声明密码套件或 EncryptedExtensions 返回未声明 ALPN" : "ServerHello selected an unoffered cipher suite or EncryptedExtensions returned an unoffered ALPN", meta: "RFC 8446 §4.1.3", alert: true },
        { dir: "ABORT", msg: "TlsClient.Handshake() -> .Err(\"tls: illegal_parameter: unoffered cipher suite / ALPN\")", meta: "fail-closed", alert: true }
      );
      verdictEl.className = "verdict-banner fail";
      verdictEl.textContent = isZh
        ? "协商一致性拦截（Fail-Closed）：拒绝任何未在 ClientHello 中声明的密码套件或 ALPN 协议。"
        : "Negotiation Guard Triggered (Fail-Closed): Rejects any cipher suite or ALPN selection not offered in ClientHello.";
    } else if (state.probe === "tamper") {
      steps.push(
        { dir: "S -> C", msg: `ServerHello (${g.name}, ${s.code}) -> HKDF (${s.hash})`, meta: `key_share ${g.sBytes}`, alert: false },
        { dir: "RECORD", msg: isZh ? "对端密文或 16 B AEAD 认证标签单比特篡改" : "Peer record ciphertext or 16 B AEAD auth tag modified (1-bit flip)", meta: "bad_record_mac", alert: true },
        { dir: "ABORT", msg: "Constant-time AEAD tag verify failed -> .Err(\"tls: bad_record_mac\")", meta: "6,091,617 rejected in stress", alert: true }
      );
      verdictEl.className = "verdict-banner fail";
      verdictEl.textContent = isZh
        ? "AEAD 完整性拦截（Fail-Closed）：常量时间标签校验失败，0.5.5 压测中 6,091,617 次篡改全部拦截（0 异常）。"
        : "AEAD Integrity Guard Triggered (Fail-Closed): Constant-time tag verification failed; 6,091,617 / 6,091,617 tampered records rejected in 0.5.5 stress testing.";
    } else {
      steps.push(
        { dir: "S -> C", msg: `ServerHello: ${g.name} (${g.code}) + ${s.iana} (${s.code})`, meta: `key_share ${g.sBytes}`, alert: false },
        { dir: "S -> C", msg: `{EncryptedExtensions${state.alpn ? ` ALPN=${state.alpn}` : ""}}${state.mtls ? ", {CertificateRequest}" : ""}, {Certificate}, {CertificateVerify}, {Finished}`, meta: "X.509 + RFC 6125", alert: false },
        {
          dir: "C -> S",
          msg: state.mtls
            ? (isZh ? "{Certificate (Client)}, {CertificateVerify (mTLS)}, {Finished} — 私钥返回前自动清零" : "{Certificate (Client)}, {CertificateVerify (mTLS)}, {Finished} — client key zeroized on return")
            : (isZh ? "{Finished} — 派生应用流量密钥（1-RTT 完成）" : "{Finished} — application traffic keys derived (1-RTT complete)"),
          meta: s.keyIv,
          alert: false
        }
      );
      verdictEl.className = "verdict-banner";
      verdictEl.textContent = isZh
        ? `握手通过 (TLS 1.3 · 1-RTT)：${g.name} (${g.kBytes} 共享密钥) + ${s.iana}${state.mtls ? " + 双向 mTLS" : ""}；启用降级哨兵检查与密钥 Zeroize。`
        : `Handshake Verified (TLS 1.3 · 1-RTT): ${g.name} (${g.kBytes} shared secret) + ${s.iana}${state.mtls ? " + Mutual TLS (mTLS)" : ""} with downgrade guard & key zeroization.`;
    }

    flowEl.innerHTML = "";
    steps.forEach((st) => {
      const li = document.createElement("li");
      li.className = st.alert ? "flow-step alert" : "flow-step";
      [
        ["flow-dir", st.dir],
        ["", st.msg],
        ["flow-meta", st.meta]
      ].forEach(([cls, txt]) => {
        const sp = document.createElement("span");
        if (cls) sp.className = cls;
        sp.textContent = txt;
        li.appendChild(sp);
      });
      flowEl.appendChild(li);
    });

    const lines = [
      "import tls",
      "",
      "var cliCfg = tls.TlsClientConfig.Default()",
      `cliCfg.enablePostQuantum = ${state.group === "pq" ? "true  // X25519MLKEM768 (0x11ec)" : "false // X25519 (0x001d)"}`,
      `cliCfg.cipherSuites = [${s.enumName}]`,
      "try cliCfg.AddRootCaPem(rootCaPem)"
    ];
    if (state.alpn) lines.push(`cliCfg.alpnProtocols = ["${state.alpn}"]`);
    if (state.mtls) {
      lines.push(
        "cliCfg.clientCertPem = clientCertPem",
        "cliCfg.clientKeyPem = clientKeyPem",
        "",
        "var srvCfg = try tls.TlsServerConfig.FromPem(srvCertPem, srvKeyPem)",
        `srvCfg.enablePostQuantum = ${state.group === "pq"}`,
        "srvCfg.requireClientAuth = true",
        "srvCfg.clientRootCaPem = clientRootCaPem"
      );
    } else {
      lines.push("", "var stream = try tls.TlsClient.Connect(\"api.example.com\", 443, cliCfg)", "defer { stream.Close() }");
    }
    const snippet = lines.join("\n");
    (configCodeEl.querySelector("code") || configCodeEl).textContent = snippet;
    const copyBtn = $("copyInspectorCode");
    if (copyBtn) copyBtn.setAttribute("data-copy", snippet);
  }

  document.querySelectorAll("[data-group]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.group = btn.getAttribute("data-group") || "pq";
      document.querySelectorAll("[data-group]").forEach((b) => b.classList.toggle("active", b === btn));
      render();
    })
  );
  document.querySelectorAll("[data-suite]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.suite = btn.getAttribute("data-suite") || "aes128";
      document.querySelectorAll("[data-suite]").forEach((b) => b.classList.toggle("active", b === btn));
      render();
    })
  );
  const mtlsBox = $("optMtls");
  if (mtlsBox) mtlsBox.addEventListener("change", () => { state.mtls = !!mtlsBox.checked; render(); });
  const alpnSel = $("optAlpn");
  if (alpnSel) alpnSel.addEventListener("change", () => { state.alpn = alpnSel.value; render(); });
  const probeSel = $("optProbe");
  if (probeSel) probeSel.addEventListener("change", () => { state.probe = probeSel.value; render(); });

  render();
})();
