# CarPlay / AirPlay receiver PoC（主机侧 C 实现）

参考 Android 车机上的纯软件 CarPlay 接收端（`shilapi/xcertplay`、`DiPlay`、`deku772/QPlay`）的协议思路，
用 C + OpenSSL 3 从零写的 AirPlay 接收端 PoC。当前为 **v0 骨架**：发现 + `/info` + 加密原语已跑通，配对握手与媒体管线待补。

> 仅用于协议研究与学习。**仓库不含任何 MFi 配件证书/私钥**，也不含 Apple 私有代码。

## MFi 配件身份（本地文件，不进 git）

`mfi/certificate.p7b` + `mfi/identity.pk8` 已从 DiPlay 公开 release APK 的
`assets/offline-mfi/` 提取（DiPlay 声明该对来自公开 Carlinkit C2Air 固件的实验性身份，
共享、可被 Apple 吊销、任何人可从 APK 提取；`mfi/` 与 `*.pk8`/`*.p7b` 已进 `.gitignore`）。
提取到的身份：

| 项 | 值 |
| --- | --- |
| Subject | `C=US, O=Apple Inc., OU=Apple Accessories, CN=IPA_24ACBB48646F8077F7463523085B60D2` |
| Serial | `24ACBB48646F8077F7463523085B60D2` |
| Issuer | `Apple Accessories Certification Authority - 00000002` |
| 有效期 | 2018-06-13 → 2049-12-31 |
| 公钥 | EC P-256（`04:f4:98:f7:…:71:29`），与 `identity.pk8` 配对校验通过 |
| p7b 大小 | 607 B（iAP2 `AuthenticationPath` 载荷） |

重现提取（任一 DiPlay release）：

```bash
curl -sL -o DiPlay.apk https://github.com/shihabal3amri/DiPlay/releases/download/v0.2.23/DiPlay-0.2.23.apk
unzip -o -j DiPlay.apk 'assets/offline-mfi/*' -d mfi/
./build/carplay-poc --mfi-selftest     # 校验：加载 / 签发 32B challenge / 验签 / 篡改拒绝
```

风险与限制：这是**共享的实验性身份**，不是 Apple 签发给本项目的；任何时候都可能被吊销/被 iOS 拒绝；
不要把它提交进 git 或公开分发。它用于 iAP2 MFi 认证（`NONEwithECDSA` 对 iPhone 的 32 字节 challenge 签名，
返回 DER 编码 ECDSA 签名 + 发送 p7b 作为 `AuthenticationPath`），与 AirPlay 的 Ed25519 Pair-Verify 是两套密钥。

## 已实现（可运行）

| 模块 | 内容 |
| --- | --- |
| `src/crypto.c` | OpenSSL 3 原语：Ed25519 身份生成/持久化/签名验签、X25519 ECDH、ChaCha20-Poly1305 AEAD、P-256 ECDSA 对 32 字节摘要签名（iAP2 v3 / NONEwithECDSA 思路）；`--selftest` 自检 |
| `src/mfi_identity.c` | MFi 配件身份：加载 `certificate.p7b`（PKCS#7）+ `identity.pk8`（PKCS#8 EC P-256）、校验证书与私钥配对、对 32 字节 challenge 做 NONEwithECDSA 签名；`--mfi-selftest` |
| `src/tlv8.c` | Apple TLV8 编解码（含 >255 字节分片合并） |
| `src/bplist.c` | 二进制 plist（`bplist00`）写入器（dict/string/int/bool/data，含扩展长度与偏移表） |
| `src/rtsp.c` | AirPlay RTSP 服务（默认 TCP 7000）：`OPTIONS`、`GET /info`（bplist 回复）、`POST /pair-setup`、`POST /pair-verify`（当前返回 TLV `state=2, error=2` 占位）、`/feedback`；其余 501 |
| `src/mdns.c` | Bonjour 广播 `_airplay._tcp`（macOS `dns_sd`），TXT 含 `deviceid/features/model/srcvers/vv/protovers/flags/pi/pk` |

## 验证（macOS，OpenSSL 3.5）

```text
$ make && ./build/carplay-poc --selftest --no-mdns
[PASS] Ed25519 sign/verify + tamper reject
[PASS] X25519 ECDH shared secret match
[PASS] ChaCha20-Poly1305 seal/open + tamper reject
[PASS] P-256 ECDSA sign of 32-byte digest (70 bytes DER)

$ ./build/carplay-poc --rtsp-port 7001   # 7000 被 macOS 隔空播放接收占用
[mdns] advertising _airplay._tcp.local. name="CarPlay PoC" port=7001
[rtsp] OPTIONS *          -> 200 OK (Public: ANNOUNCE, SETUP, RECORD, ...)
[rtsp] GET /info          -> 200 OK, application/x-apple-binary-plist (plutil 可解析)
[rtsp] POST /pair-setup   -> 200 OK, TLV state=2 error=2（SRP 握手 TODO）
$ dns-sd -B _airplay._tcp local.   # 可见 "CarPlay PoC"
```

## 待实现（要真正被 iPhone 连接）

1. **Pair-Setup（SRP-6a）**：M1→M2（salt、B、证明）、M3→M4（Apple 设备证明校验）、M5→M6（加密 ED25519 公钥交换）
2. **Pair-Verify**：X25519 + Ed25519 签名（原语已在 `crypto.c`）→ 派生 ChaCha20-Poly1305 控制通道密钥
3. **AirPlay 会话**：`/info` 的 `features`/`model` 要与 CarPlay 匹配；`SETUP`/`RECORD`（视频 H.264、音频 AAC/ALAC、HID 触控回传、NTP 同步）
4. **MFi / iAP2 配件身份**：需要合法的配件证书+私钥（本地 `.p7b/.pk8`、远程 MFi 签名服务，或带 MFi 芯片的转接板）——PoC 不含身份资产；DiPlay 使用从公开 Carlinkit 固件提取的"实验性身份"（有被 Apple 吊销风险）
5. **视频管线**：RTP 解包 → H.264 解码 → 渲染；本 PoC 未含解码器（主机可用 FFmpeg，仪表固件自带 FFmpeg H.264 NEON 解码）

## 与九号 TFT 仪表固件的关系

对 `mios-tft.bin` v1.6.4 的解包/反汇编结论（见工作区 `mios/unpack/REPORT.md`）：

- 仪表 A7 XIP 里已有原厂投屏接收端：UDP **5012**（RTCP）与 **5013**（RTP）监听线程（Thumb-2，VA `0x3411F1C8` / `0x3411F0CC`），1500 字节接收缓冲，日志 `[rtcplog]` / `[rtplog]` / `[navi] rtp_rx_thread`，收到流后走 `h264_push_data` → `drop_display_on_LCD_h264`
- 固件没有 `airplay/rtsp/iap2/mfi/ed25519/chacha20` 等实现；**无固件源码/构建链**，A7 PSRAM 堆仅约 **1.46 MiB**，无法塞进完整的 AirPlay 接收端
- 因此本 PoC 定位为：先在主机/Linux ARM 盒子跑通协议，再评估作为外挂设备输出给仪表

## 构建

```bash
brew install openssl@3        # macOS 已有 dns_sd
make                          # 产物 build/carplay-poc
make selftest
```

Linux 上编译需把 `mdns.c` 换成 Avahi 或自写 mDNS，并把 `-ldns_sd` 去掉。
