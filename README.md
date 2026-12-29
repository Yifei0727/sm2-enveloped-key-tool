# SM2 密钥对保护模拟工具（GM/T 0009-2012）

基于 **Rust + Tauri v2** 构建的跨平台桌面工具，用于模拟生成、查看与校验符合 **GM/T 0009-2012 §7.4** 的 `SM2EnvelopedKey` ASN.1 DER 编码密钥文件。

## 标准结构说明

遵循 GM/T 0009-2012 §7.1、§7.2 与 §7.4 定义：

```asn1
SM2EnvelopedKey ::= SEQUENCE {
    symAlgID               AlgorithmIdentifier, -- 对称密码算法标识（默认 1.2.156.10197.1.104.1 SM4-ECB + NULL）
    symEncryptedKey        SM2Cipher,           -- 外部 SM2 公钥加密的 128 位随机 SM4 密钥
    Sm2PublicKey           SM2PublicKey,        -- BIT STRING (04 || X || Y)，共 65 字节
    Sm2EncryptedPrivateKey BIT STRING           -- SM4-ECB 加密的新 SM2 私钥 d（默认 NoPadding 32 字节）
}

SM2Cipher ::= SEQUENCE {
    XCoordinate INTEGER,
    YCoordinate INTEGER,
    HASH        OCTET STRING SIZE(32),          -- SM3 杂凑值 (C3)
    CipherText  OCTET STRING                    -- 与明文等长的密文 (C2)
}
```

## 主要功能

- **生成保护密钥**
  - 输入外部接收方 SM2 公钥 `X`、`Y`（支持 64 位十六进制、可选 `0x`/空白/分隔符，粘贴 128 位 `X||Y` 或 130 位 `04||X||Y` 自动拆分）。
  - 一键生成测试接收方 SM2 密钥对用于模拟验证。
  - 随机生成新的 SM2 密钥对与 16 字节 SM4 对称密钥，按 GM/T 0009-2012 流程封装为严格 DER 编码。
  - 高级选项可切换 `symAlgID` OID（`SM4-ECB 1.2.156.10197.1.104.1` / `SM4 1.2.156.10197.1.104`）、`NULL` 参数以及私钥填充模式（`NoPadding 32 字节` / `PKCS#7 48 字节`）。
  - 支持直接保存 `.der` 文件，或复制 Hex / Base64 / PEM。
- **解析与解密校验**
  - 支持打开本地二进制 `.der` 文件或粘贴 Hex / Base64 / PEM。
  - 内置 **ASN.1 DER 结构树** 解析器，逐项展示字段名、Tag、偏移、长度与解码摘要。
  - 输入外部接收方 SM2 私钥 `d` 后，可解密恢复 SM4 密钥与新 SM2 私钥，并校验推导出的公钥是否与 `Sm2PublicKey` 完全一致。

## 本地开发与测试

```bash
# 运行纯 Rust 核心单元测试（含 OpenSSL asn1parse 交叉校验）
cargo test --manifest-path crates/gmt0009-core/Cargo.toml

# 安装前端依赖并校验构建
npm install
npx tsc --noEmit
npm run build

# 启动桌面应用开发模式
npm run tauri dev
```

## 发布产物说明

- **macOS Universal (`arm64` + `x86_64`)**: `SM2EnvelopedKeyTool-macos-universal.app.zip` / `.dmg`
  - 构建产物使用 Ad-hoc 签名（未经过 Apple 公证）。首次打开若 macOS 提示“已损坏”或“无法验证开发者”，请在终端执行：
    ```bash
    xattr -cr /Applications/SM2EnvelopedKeyTool.app
    ```
- **Windows x64**:
  - `SM2EnvelopedKeyTool-windows-x64-portable.exe`：单体绿色版（免安装，Windows 10/11 系统通常已内置 WebView2 Runtime）。
  - `SM2EnvelopedKeyTool-windows-x64-setup.exe`：NSIS 安装包（自动检测并引导安装 WebView2 Runtime）。
