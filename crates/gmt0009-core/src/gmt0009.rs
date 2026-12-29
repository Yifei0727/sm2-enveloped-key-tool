use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use gmcrypto_core::asn1::ciphertext;
use gmcrypto_core::sm2::{self, Sm2PrivateKey, Sm2PublicKey};
use gmcrypto_core::sm4::Sm4Cipher;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::asn1_der::{
    decode_bit_string, decode_oid, encode_bit_string, encode_null, encode_oid, encode_sequence,
    expect_tag, inspect_sm2_enveloped_key, read_tlv, Asn1Node, DerError, TAG_BIT_STRING, TAG_NULL,
    TAG_OID, TAG_SEQUENCE,
};

pub const OID_SM4: &str = "1.2.156.10197.1.104";
pub const OID_SM4_ECB: &str = "1.2.156.10197.1.104.1";

const OID_SM4_ARCS: &[u64] = &[1, 2, 156, 10197, 1, 104];
const OID_SM4_ECB_ARCS: &[u64] = &[1, 2, 156, 10197, 1, 104, 1];

#[derive(Debug, Error)]
pub enum Gmt0009Error {
    #[error("参数格式错误: {0}")]
    InvalidInput(String),
    #[error("SM2 公钥 (X, Y) 不在 sm2p256v1 椭圆曲线上或为无穷远点")]
    InvalidPublicKey,
    #[error("SM2 私钥 d 无效（须满足 1 <= d < n）")]
    InvalidPrivateKey,
    #[error("DER 编码/解析错误: {0}")]
    Der(#[from] DerError),
    #[error("不支持的对称算法 OID: {0}（仅支持 SM4 / SM4-ECB）")]
    UnsupportedSymAlg(String),
    #[error("随机源或国密算法运算失败: {0}")]
    Crypto(String),
    #[error("解密后的对称密钥长度非法: 期望 16 字节 (SM4)，实际 {0} 字节")]
    InvalidSymKeyLength(usize),
    #[error("SM2 私钥密文长度非法: {0} 字节（仅支持 32 字节 NoPadding 或 48 字节 PKCS#7）")]
    InvalidEncryptedPrivateKeyLength(usize),
    #[error("SM2 私钥密文 PKCS#7 填充校验失败")]
    InvalidPadding,
    #[error("SM2Cipher 密文结构无效（HASH 长度非 32 字节或字段非法）")]
    InvalidCiphertext,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SymAlgOid {
    /// 1.2.156.10197.1.104.1 (SM4-ECB)
    #[default]
    Sm4Ecb,
    /// 1.2.156.10197.1.104 (SM4)
    Sm4,
}

impl SymAlgOid {
    pub fn as_str(&self) -> &'static str {
        match self {
            SymAlgOid::Sm4Ecb => OID_SM4_ECB,
            SymAlgOid::Sm4 => OID_SM4,
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            SymAlgOid::Sm4Ecb => "SM4-ECB",
            SymAlgOid::Sm4 => "SM4",
        }
    }

    fn arcs(&self) -> &'static [u64] {
        match self {
            SymAlgOid::Sm4Ecb => OID_SM4_ECB_ARCS,
            SymAlgOid::Sm4 => OID_SM4_ARCS,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivateKeyPadding {
    /// 无填充：32 字节私钥恰好为 2 个 SM4 分组 (32 字节密文)
    #[default]
    NoPadding,
    /// PKCS#7 填充：32 字节私钥补 16 个 0x10 (48 字节密文)
    Pkcs7,
}

impl PrivateKeyPadding {
    pub fn display_name(&self) -> &'static str {
        match self {
            PrivateKeyPadding::NoPadding => "NoPadding (32 字节)",
            PrivateKeyPadding::Pkcs7 => "PKCS#7 (48 字节)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerateOptions {
    #[serde(default)]
    pub sym_alg_oid: SymAlgOid,
    #[serde(default = "default_true")]
    pub include_alg_null_param: bool,
    #[serde(default)]
    pub padding: PrivateKeyPadding,
}

fn default_true() -> bool {
    true
}

impl Default for GenerateOptions {
    fn default() -> Self {
        Self {
            sym_alg_oid: SymAlgOid::Sm4Ecb,
            include_alg_null_param: true,
            padding: PrivateKeyPadding::NoPadding,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedTestKeypair {
    pub private_key_hex: String,
    pub public_key_x_hex: String,
    pub public_key_y_hex: String,
    pub public_key_uncompressed_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnvelopedKeyResult {
    pub der_bytes: Vec<u8>,
    pub der_hex: String,
    pub der_base64: String,
    pub der_pem: String,
    pub der_size: usize,
    pub external_public_key_x: String,
    pub external_public_key_y: String,
    pub generated_private_key_d: String,
    pub generated_public_key_x: String,
    pub generated_public_key_y: String,
    pub generated_public_key_uncompressed: String,
    pub symmetric_key_hex: String,
    pub sym_alg_oid: String,
    pub sym_alg_name: String,
    pub include_alg_null_param: bool,
    pub padding_mode: String,
    pub encrypted_private_key_hex: String,
    pub sm2_cipher_c1_x: String,
    pub sm2_cipher_c1_y: String,
    pub sm2_cipher_c3_hash: String,
    pub sm2_cipher_c2_ciphertext: String,
    pub asn1_tree: Asn1Node,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedEnvelopedKey {
    pub der_hex: String,
    pub der_base64: String,
    pub der_size: usize,
    pub sym_alg_oid: String,
    pub sym_alg_name: String,
    pub has_null_param: bool,
    pub sm2_cipher_c1_x: String,
    pub sm2_cipher_c1_y: String,
    pub sm2_cipher_c3_hash: String,
    pub sm2_cipher_c2_ciphertext: String,
    pub sm2_public_key_uncompressed: String,
    pub sm2_public_key_x: String,
    pub sm2_public_key_y: String,
    pub public_key_on_curve: bool,
    pub encrypted_private_key_hex: String,
    pub encrypted_private_key_len: usize,
    pub detected_padding_hint: String,
    pub asn1_tree: Asn1Node,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub matched: bool,
    pub message: String,
    pub recovered_sym_key_hex: String,
    pub recovered_private_key_d: String,
    pub derived_public_key_x: String,
    pub derived_public_key_y: String,
    pub detected_padding: String,
    pub parsed: ParsedEnvelopedKey,
}

struct RawParsedEnvelope {
    sym_alg_oid: String,
    has_null_param: bool,
    sym_encrypted_key_der: Vec<u8>,
    c1_x: [u8; 32],
    c1_y: [u8; 32],
    c3_hash: [u8; 32],
    c2_ciphertext: Vec<u8>,
    sm2_public_key: Vec<u8>,
    sm2_encrypted_private_key: Vec<u8>,
}

/// Normalize a 32-byte (256-bit) hex string, stripping whitespace, colons, hyphens, and optional `0x` prefix.
pub fn normalize_hex_32(input: &str, field_name: &str) -> Result<[u8; 32], Gmt0009Error> {
    let cleaned = strip_hex_formatting(input);
    if cleaned.len() != 64 {
        return Err(Gmt0009Error::InvalidInput(format!(
            "{field_name} 必须为 64 个十六进制字符（32 字节），当前为 {} 个字符",
            cleaned.len()
        )));
    }
    let bytes = hex::decode(&cleaned).map_err(|e| {
        Gmt0009Error::InvalidInput(format!("{field_name} 包含非法十六进制字符: {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        Gmt0009Error::InvalidInput(format!("{field_name} 长度必须为 32 字节"))
    })?;
    Ok(arr)
}

fn strip_hex_formatting(input: &str) -> String {
    let trimmed = input.trim();
    let no_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    no_prefix
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect()
}

fn format_pem(der: &[u8]) -> String {
    let b64 = BASE64_STD.encode(der);
    let mut out = String::from("-----BEGIN SM2 ENVELOPED KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END SM2 ENVELOPED KEY-----\n");
    out
}

/// Generate a random SM2 key pair for testing/simulation purposes.
pub fn generate_test_keypair() -> Result<GeneratedTestKeypair, Gmt0009Error> {
    let mut rng = getrandom::SysRng;
    let priv_key = Sm2PrivateKey::generate(&mut rng)
        .map_err(|_| Gmt0009Error::Crypto("生成测试 SM2 密钥对失败".into()))?;
    let d = priv_key.to_bytes_be();
    let pub_sec1 = priv_key.public_key().to_sec1_uncompressed();
    Ok(GeneratedTestKeypair {
        private_key_hex: hex::encode_upper(d),
        public_key_x_hex: hex::encode_upper(&pub_sec1[1..33]),
        public_key_y_hex: hex::encode_upper(&pub_sec1[33..65]),
        public_key_uncompressed_hex: hex::encode_upper(pub_sec1),
    })
}

/// Generate a fresh random SM2 key pair and protect it with the external SM2 public key (X, Y)
/// using GM/T 0009-2012 §7.4 `SM2EnvelopedKey` ASN.1 DER encoding.
pub fn generate_sm2_enveloped_key(
    ext_x_hex: &str,
    ext_y_hex: &str,
    opts: GenerateOptions,
) -> Result<EnvelopedKeyResult, Gmt0009Error> {
    let ext_x = normalize_hex_32(ext_x_hex, "外部公钥 X")?;
    let ext_y = normalize_hex_32(ext_y_hex, "外部公钥 Y")?;

    let mut ext_sec1 = [0u8; 65];
    ext_sec1[0] = 0x04;
    ext_sec1[1..33].copy_from_slice(&ext_x);
    ext_sec1[33..65].copy_from_slice(&ext_y);
    let ext_pub = Sm2PublicKey::from_sec1_bytes(&ext_sec1).ok_or(Gmt0009Error::InvalidPublicKey)?;

    // a) Generate a fresh SM2 key pair.
    let mut rng = getrandom::SysRng;
    let new_priv = Sm2PrivateKey::generate(&mut rng)
        .map_err(|_| Gmt0009Error::Crypto("生成新 SM2 密钥对失败".into()))?;
    let d_bytes = new_priv.to_bytes_be();
    let new_pub_sec1 = new_priv.public_key().to_sec1_uncompressed();

    // Generate a random 128-bit SM4 symmetric key.
    let mut sym_key = [0u8; 16];
    getrandom::fill(&mut sym_key)
        .map_err(|e| Gmt0009Error::Crypto(format!("生成随机 SM4 对称密钥失败: {e}")))?;

    // b) Encrypt SM2 private key with SM4-ECB.
    let sm4 = Sm4Cipher::new(&sym_key);
    let enc_priv_bytes = encrypt_sm4_ecb(&sm4, &d_bytes, opts.padding);

    // c) Encrypt symmetric key with external SM2 public key (GM/T 0009-2012 §7.2 SM2Cipher DER).
    let sym_encrypted_key_der = sm2::encrypt(&ext_pub, &sym_key, &mut rng)
        .map_err(|_| Gmt0009Error::Crypto("使用外部 SM2 公钥加密对称密钥失败".into()))?;
    let parsed_ct =
        ciphertext::decode(&sym_encrypted_key_der).ok_or(Gmt0009Error::InvalidCiphertext)?;

    // d) Assemble SM2EnvelopedKey ::= SEQUENCE { symAlgID, symEncryptedKey, Sm2PublicKey, Sm2EncryptedPrivateKey }.
    let mut sym_alg_body = encode_oid(opts.sym_alg_oid.arcs())?;
    if opts.include_alg_null_param {
        sym_alg_body.extend_from_slice(&encode_null());
    }
    let sym_alg_id = encode_sequence(&sym_alg_body);
    let sm2_pub_bit_str = encode_bit_string(&new_pub_sec1);
    let sm2_enc_priv_bit_str = encode_bit_string(&enc_priv_bytes);

    let mut env_body = Vec::with_capacity(
        sym_alg_id.len()
            + sym_encrypted_key_der.len()
            + sm2_pub_bit_str.len()
            + sm2_enc_priv_bit_str.len(),
    );
    env_body.extend_from_slice(&sym_alg_id);
    env_body.extend_from_slice(&sym_encrypted_key_der);
    env_body.extend_from_slice(&sm2_pub_bit_str);
    env_body.extend_from_slice(&sm2_enc_priv_bit_str);
    let der_bytes = encode_sequence(&env_body);

    let asn1_tree = inspect_sm2_enveloped_key(&der_bytes)?;
    let der_hex = hex::encode_upper(&der_bytes);
    let der_base64 = BASE64_STD.encode(&der_bytes);
    let der_pem = format_pem(&der_bytes);

    Ok(EnvelopedKeyResult {
        der_size: der_bytes.len(),
        der_bytes,
        der_hex,
        der_base64,
        der_pem,
        external_public_key_x: hex::encode_upper(ext_x),
        external_public_key_y: hex::encode_upper(ext_y),
        generated_private_key_d: hex::encode_upper(d_bytes),
        generated_public_key_x: hex::encode_upper(&new_pub_sec1[1..33]),
        generated_public_key_y: hex::encode_upper(&new_pub_sec1[33..65]),
        generated_public_key_uncompressed: hex::encode_upper(new_pub_sec1),
        symmetric_key_hex: hex::encode_upper(sym_key),
        sym_alg_oid: opts.sym_alg_oid.as_str().to_string(),
        sym_alg_name: opts.sym_alg_oid.display_name().to_string(),
        include_alg_null_param: opts.include_alg_null_param,
        padding_mode: opts.padding.display_name().to_string(),
        encrypted_private_key_hex: hex::encode_upper(&enc_priv_bytes),
        sm2_cipher_c1_x: hex::encode_upper(parsed_ct.x),
        sm2_cipher_c1_y: hex::encode_upper(parsed_ct.y),
        sm2_cipher_c3_hash: hex::encode_upper(parsed_ct.hash),
        sm2_cipher_c2_ciphertext: hex::encode_upper(&parsed_ct.ciphertext),
        asn1_tree,
    })
}

fn encrypt_sm4_ecb(sm4: &Sm4Cipher, d_bytes: &[u8; 32], padding: PrivateKeyPadding) -> Vec<u8> {
    match padding {
        PrivateKeyPadding::NoPadding => {
            let mut out = [0u8; 32];
            let mut b0: [u8; 16] = d_bytes[0..16].try_into().unwrap();
            let mut b1: [u8; 16] = d_bytes[16..32].try_into().unwrap();
            sm4.encrypt_block(&mut b0);
            sm4.encrypt_block(&mut b1);
            out[0..16].copy_from_slice(&b0);
            out[16..32].copy_from_slice(&b1);
            out.to_vec()
        }
        PrivateKeyPadding::Pkcs7 => {
            let mut out = [0u8; 48];
            let mut b0: [u8; 16] = d_bytes[0..16].try_into().unwrap();
            let mut b1: [u8; 16] = d_bytes[16..32].try_into().unwrap();
            let mut b2 = [0x10u8; 16];
            sm4.encrypt_block(&mut b0);
            sm4.encrypt_block(&mut b1);
            sm4.encrypt_block(&mut b2);
            out[0..16].copy_from_slice(&b0);
            out[16..32].copy_from_slice(&b1);
            out[32..48].copy_from_slice(&b2);
            out.to_vec()
        }
    }
}

fn decrypt_sm4_ecb(sm4: &Sm4Cipher, ciphertext: &[u8]) -> Result<([u8; 32], &'static str), Gmt0009Error> {
    match ciphertext.len() {
        32 => {
            let mut b0: [u8; 16] = ciphertext[0..16].try_into().unwrap();
            let mut b1: [u8; 16] = ciphertext[16..32].try_into().unwrap();
            sm4.decrypt_block(&mut b0);
            sm4.decrypt_block(&mut b1);
            let mut d = [0u8; 32];
            d[0..16].copy_from_slice(&b0);
            d[16..32].copy_from_slice(&b1);
            Ok((d, "NoPadding (32 字节)"))
        }
        48 => {
            let mut b0: [u8; 16] = ciphertext[0..16].try_into().unwrap();
            let mut b1: [u8; 16] = ciphertext[16..32].try_into().unwrap();
            let mut b2: [u8; 16] = ciphertext[32..48].try_into().unwrap();
            sm4.decrypt_block(&mut b0);
            sm4.decrypt_block(&mut b1);
            sm4.decrypt_block(&mut b2);
            if b2.iter().any(|&byte| byte != 0x10) {
                return Err(Gmt0009Error::InvalidPadding);
            }
            let mut d = [0u8; 32];
            d[0..16].copy_from_slice(&b0);
            d[16..32].copy_from_slice(&b1);
            Ok((d, "PKCS#7 (48 字节)"))
        }
        n => Err(Gmt0009Error::InvalidEncryptedPrivateKeyLength(n)),
    }
}

/// Auto-detect and decode PEM, Hex, or Base64 input into raw DER bytes.
pub fn decode_der_input(input: &str) -> Result<Vec<u8>, Gmt0009Error> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Gmt0009Error::InvalidInput("输入内容为空".into()));
    }

    // 1. PEM detection
    if trimmed.contains("-----BEGIN") {
        let body: String = trimmed
            .lines()
            .filter(|line| {
                let l = line.trim();
                !l.is_empty() && !l.starts_with("-----BEGIN") && !l.starts_with("-----END")
            })
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect();
        return BASE64_STD
            .decode(body)
            .map_err(|e| Gmt0009Error::InvalidInput(format!("PEM Base64 解码失败: {e}")));
    }

    // 2. Hex detection (all hex digits after stripping whitespace/colon/hyphen/0x)
    let stripped_hex = strip_hex_formatting(trimmed);
    if !stripped_hex.is_empty()
        && stripped_hex.len() % 2 == 0
        && stripped_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return hex::decode(&stripped_hex)
            .map_err(|e| Gmt0009Error::InvalidInput(format!("Hex 解码失败: {e}")));
    }

    // 3. Base64 fallback
    let b64_compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    BASE64_STD
        .decode(&b64_compact)
        .map_err(|_| Gmt0009Error::InvalidInput("无法识别输入格式（支持 Hex、Base64 或 PEM）".into()))
}

fn parse_raw_envelope(der: &[u8]) -> Result<RawParsedEnvelope, Gmt0009Error> {
    let (_, root_val, root_rest) = expect_tag(der, TAG_SEQUENCE)?;
    if !root_rest.is_empty() {
        return Err(DerError::TrailingBytes(root_rest.len()).into());
    }

    // 1. symAlgID
    let (alg_hdr, alg_val, after_alg) = expect_tag(root_val, TAG_SEQUENCE)?;
    let _ = alg_hdr;
    let (_, oid_val, alg_rest) = expect_tag(alg_val, TAG_OID)?;
    let sym_alg_oid = decode_oid(oid_val)?;
    let has_null_param = if alg_rest.is_empty() {
        false
    } else {
        let (p_tag, _, p_val, p_rest) = read_tlv(alg_rest)?;
        if !p_rest.is_empty() {
            return Err(DerError::InvalidStructure("symAlgID 含多余字段".into()).into());
        }
        p_tag == TAG_NULL && p_val.is_empty()
    };

    // 2. symEncryptedKey (SM2Cipher)
    let (ct_hdr, ct_val, after_ct) = expect_tag(after_alg, TAG_SEQUENCE)?;
    let sym_encrypted_key_der = after_alg[..ct_hdr + ct_val.len()].to_vec();
    let ct = ciphertext::decode(&sym_encrypted_key_der).ok_or(Gmt0009Error::InvalidCiphertext)?;

    // 3. Sm2PublicKey
    let (_, pub_val, after_pub) = expect_tag(after_ct, TAG_BIT_STRING)?;
    let sm2_public_key = decode_bit_string(pub_val)?.to_vec();

    // 4. Sm2EncryptedPrivateKey
    let (_, ep_val, after_ep) = expect_tag(after_pub, TAG_BIT_STRING)?;
    if !after_ep.is_empty() {
        return Err(DerError::InvalidStructure("SM2EnvelopedKey 含多余字段".into()).into());
    }
    let sm2_encrypted_private_key = decode_bit_string(ep_val)?.to_vec();

    Ok(RawParsedEnvelope {
        sym_alg_oid,
        has_null_param,
        sym_encrypted_key_der,
        c1_x: ct.x,
        c1_y: ct.y,
        c3_hash: ct.hash,
        c2_ciphertext: ct.ciphertext,
        sm2_public_key,
        sm2_encrypted_private_key,
    })
}

fn sym_alg_label(oid: &str) -> String {
    match oid {
        OID_SM4_ECB => "SM4-ECB".into(),
        OID_SM4 => "SM4".into(),
        other => format!("未知 ({other})"),
    }
}

/// Parse DER bytes into a structured `ParsedEnvelopedKey` summary + full ASN.1 tree.
pub fn parse_sm2_enveloped_key(der: &[u8]) -> Result<ParsedEnvelopedKey, Gmt0009Error> {
    let raw = parse_raw_envelope(der)?;
    let asn1_tree = inspect_sm2_enveloped_key(der)?;

    let (pub_x, pub_y, on_curve) = if raw.sm2_public_key.len() == 65 && raw.sm2_public_key[0] == 0x04 {
        let on_curve = Sm2PublicKey::from_sec1_bytes(&raw.sm2_public_key).is_some();
        (
            hex::encode_upper(&raw.sm2_public_key[1..33]),
            hex::encode_upper(&raw.sm2_public_key[33..65]),
            on_curve,
        )
    } else {
        (String::new(), String::new(), false)
    };

    let detected_padding_hint = match raw.sm2_encrypted_private_key.len() {
        32 => "NoPadding (32 字节)".into(),
        48 => "PKCS#7 (48 字节)".into(),
        n => format!("异常长度 ({n} 字节)"),
    };

    Ok(ParsedEnvelopedKey {
        der_hex: hex::encode_upper(der),
        der_base64: BASE64_STD.encode(der),
        der_size: der.len(),
        sym_alg_name: sym_alg_label(&raw.sym_alg_oid),
        sym_alg_oid: raw.sym_alg_oid,
        has_null_param: raw.has_null_param,
        sm2_cipher_c1_x: hex::encode_upper(raw.c1_x),
        sm2_cipher_c1_y: hex::encode_upper(raw.c1_y),
        sm2_cipher_c3_hash: hex::encode_upper(raw.c3_hash),
        sm2_cipher_c2_ciphertext: hex::encode_upper(&raw.c2_ciphertext),
        sm2_public_key_uncompressed: hex::encode_upper(&raw.sm2_public_key),
        sm2_public_key_x: pub_x,
        sm2_public_key_y: pub_y,
        public_key_on_curve: on_curve,
        encrypted_private_key_len: raw.sm2_encrypted_private_key.len(),
        encrypted_private_key_hex: hex::encode_upper(&raw.sm2_encrypted_private_key),
        detected_padding_hint,
        asn1_tree,
    })
}

/// Decrypt an `SM2EnvelopedKey` DER structure using the external recipient's SM2 private key `d`,
/// and verify that the recovered SM2 private key matches the embedded `Sm2PublicKey`.
pub fn verify_sm2_enveloped_key(
    der: &[u8],
    ext_priv_d_hex: &str,
) -> Result<VerifyResult, Gmt0009Error> {
    let raw = parse_raw_envelope(der)?;
    let parsed = parse_sm2_enveloped_key(der)?;

    if raw.sym_alg_oid != OID_SM4_ECB && raw.sym_alg_oid != OID_SM4 {
        return Err(Gmt0009Error::UnsupportedSymAlg(raw.sym_alg_oid));
    }

    let ext_d_bytes = normalize_hex_32(ext_priv_d_hex, "外部私钥 d")?;
    let ext_priv = Sm2PrivateKey::from_bytes_be(&ext_d_bytes)
        .into_option()
        .ok_or(Gmt0009Error::InvalidPrivateKey)?;

    // Decrypt SM4 symmetric key using external SM2 private key.
    let sym_key_vec = sm2::decrypt(&ext_priv, &raw.sym_encrypted_key_der)
        .map_err(|_| Gmt0009Error::Crypto("SM2 解密对称密钥失败（请检查外部私钥是否匹配）".into()))?;
    if sym_key_vec.len() != 16 {
        return Err(Gmt0009Error::InvalidSymKeyLength(sym_key_vec.len()));
    }
    let sym_key: [u8; 16] = sym_key_vec.try_into().unwrap();

    // Decrypt SM2 private key using SM4-ECB.
    let sm4 = Sm4Cipher::new(&sym_key);
    let (recovered_d, detected_padding) = decrypt_sm4_ecb(&sm4, &raw.sm2_encrypted_private_key)?;

    // Derive public key from recovered private key and compare against embedded Sm2PublicKey.
    let recovered_priv = Sm2PrivateKey::from_bytes_be(&recovered_d)
        .into_option()
        .ok_or(Gmt0009Error::InvalidPrivateKey)?;
    let derived_pub = recovered_priv.public_key().to_sec1_uncompressed();
    let matched = derived_pub.as_slice() == raw.sm2_public_key.as_slice();

    let message = if matched {
        format!("解密与密钥对一致性校验通过（{detected_padding}）")
    } else {
        "解密成功但推导出的公钥与封装中的 Sm2PublicKey 不一致".into()
    };

    Ok(VerifyResult {
        matched,
        message,
        recovered_sym_key_hex: hex::encode_upper(sym_key),
        recovered_private_key_d: hex::encode_upper(recovered_d),
        derived_public_key_x: hex::encode_upper(&derived_pub[1..33]),
        derived_public_key_y: hex::encode_upper(&derived_pub[33..65]),
        detected_padding: detected_padding.to_string(),
        parsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn oid_der_bytes_match_standard() {
        let sm4_ecb = encode_oid(OID_SM4_ECB_ARCS).unwrap();
        assert_eq!(
            hex::encode_upper(sm4_ecb),
            "06082A811CCF55016801"
        );
        let sm4 = encode_oid(OID_SM4_ARCS).unwrap();
        assert_eq!(
            hex::encode_upper(sm4),
            "06072A811CCF550168"
        );
    }

    #[test]
    fn roundtrip_all_option_combinations() {
        let recipient = generate_test_keypair().unwrap();
        for &sym_alg_oid in &[SymAlgOid::Sm4Ecb, SymAlgOid::Sm4] {
            for &include_alg_null_param in &[true, false] {
                for &padding in &[PrivateKeyPadding::NoPadding, PrivateKeyPadding::Pkcs7] {
                    let opts = GenerateOptions {
                        sym_alg_oid,
                        include_alg_null_param,
                        padding,
                    };
                    let res = generate_sm2_enveloped_key(
                        &recipient.public_key_x_hex,
                        &recipient.public_key_y_hex,
                        opts,
                    )
                    .expect("generate should succeed");

                    // Check encrypted private key size matches padding.
                    let enc_len = res.encrypted_private_key_hex.len() / 2;
                    let expected_len = match padding {
                        PrivateKeyPadding::NoPadding => 32,
                        PrivateKeyPadding::Pkcs7 => 48,
                    };
                    assert_eq!(enc_len, expected_len);

                    // Check PEM/Base64/Hex/multiline-Hex decoding all match exact DER.
                    let multiline_hex = res
                        .der_hex
                        .as_bytes()
                        .chunks(64)
                        .map(|chunk| std::str::from_utf8(chunk).unwrap())
                        .collect::<Vec<_>>()
                        .join("\n");
                    assert!(multiline_hex.lines().all(|line| line.len() <= 64));
                    assert_eq!(decode_der_input(&res.der_hex).unwrap(), res.der_bytes);
                    assert_eq!(decode_der_input(&multiline_hex).unwrap(), res.der_bytes);
                    assert_eq!(decode_der_input(&res.der_base64).unwrap(), res.der_bytes);
                    assert_eq!(decode_der_input(&res.der_pem).unwrap(), res.der_bytes);

                    // Check full decryption and key-pair verification.
                    let verify = verify_sm2_enveloped_key(&res.der_bytes, &recipient.private_key_hex)
                        .expect("verify should succeed");
                    assert!(verify.matched, "{}", verify.message);
                    assert_eq!(verify.recovered_sym_key_hex, res.symmetric_key_hex);
                    assert_eq!(verify.recovered_private_key_d, res.generated_private_key_d);
                    assert_eq!(verify.derived_public_key_x, res.generated_public_key_x);
                    assert_eq!(verify.derived_public_key_y, res.generated_public_key_y);
                    assert_eq!(verify.parsed.sym_alg_oid, sym_alg_oid.as_str());
                    assert_eq!(verify.parsed.has_null_param, include_alg_null_param);
                    assert!(verify.parsed.public_key_on_curve);
                    assert_eq!(verify.parsed.sm2_public_key_uncompressed.len(), 130);
                    assert!(verify.parsed.sm2_public_key_uncompressed.starts_with("04"));
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_inputs_and_off_curve_point() {
        assert!(generate_sm2_enveloped_key("1234", "5678", GenerateOptions::default()).is_err());
        let ones = "00".repeat(31) + "01";
        let err = generate_sm2_enveloped_key(&ones, &ones, GenerateOptions::default());
        assert!(matches!(err, Err(Gmt0009Error::InvalidPublicKey)));
    }

    #[test]
    fn rejects_wrong_private_key_and_tampered_der() {
        let recipient_a = generate_test_keypair().unwrap();
        let recipient_b = generate_test_keypair().unwrap();
        let res = generate_sm2_enveloped_key(
            &recipient_a.public_key_x_hex,
            &recipient_a.public_key_y_hex,
            GenerateOptions::default(),
        )
        .unwrap();

        // Wrong recipient key must fail.
        assert!(verify_sm2_enveloped_key(&res.der_bytes, &recipient_b.private_key_hex).is_err());

        // Tamper last byte (inside Sm2EncryptedPrivateKey) -> must mismatch.
        let mut tampered_priv = res.der_bytes.clone();
        *tampered_priv.last_mut().unwrap() ^= 0xFF;
        let verify_bad = verify_sm2_enveloped_key(&tampered_priv, &recipient_a.private_key_hex);
        match verify_bad {
            Ok(v) => assert!(!v.matched),
            Err(_) => {}
        }

        // Trailing garbage byte must fail strict DER parse.
        let mut trailing = res.der_bytes.clone();
        trailing.push(0x00);
        assert!(parse_sm2_enveloped_key(&trailing).is_err());

        // Tamper inside SM2Cipher HASH (find C3 bytes in DER and flip one byte).
        let hash_bytes = hex::decode(&res.sm2_cipher_c3_hash).unwrap();
        let pos = res
            .der_bytes
            .windows(hash_bytes.len())
            .position(|w| w == hash_bytes.as_slice())
            .expect("C3 hash should appear in DER");
        let mut tampered_hash = res.der_bytes.clone();
        tampered_hash[pos] ^= 0x01;
        assert!(verify_sm2_enveloped_key(&tampered_hash, &recipient_a.private_key_hex).is_err());
    }

    #[test]
    fn normalizes_hex_with_prefix_and_separators() {
        let raw = "0x".to_string() + &vec!["AB"; 32].join(":");
        let arr = normalize_hex_32(&raw, "test").unwrap();
        assert_eq!(arr, [0xAB; 32]);
    }

    #[test]
    fn openssl_asn1parse_accepts_generated_der() {
        let recipient = generate_test_keypair().unwrap();
        let res = generate_sm2_enveloped_key(
            &recipient.public_key_x_hex,
            &recipient.public_key_y_hex,
            GenerateOptions::default(),
        )
        .unwrap();

        // Write temp DER and inspect with OpenSSL if installed.
        let tmp = std::env::temp_dir().join("sm2_enveloped_key_test.der");
        std::fs::write(&tmp, &res.der_bytes).unwrap();
        let output = Command::new("openssl")
            .args(["asn1parse", "-inform", "DER", "-i", "-in"])
            .arg(&tmp)
            .output();
        let _ = std::fs::remove_file(&tmp);

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "openssl asn1parse failed: stdout={stdout}\nstderr={stderr}"
            );
            assert!(
                stdout.contains("sm4-ecb") || stdout.contains("1.2.156.10197.1.104.1"),
                "missing SM4-ECB OID:\n{stdout}"
            );
            assert!(stdout.contains("NULL"), "missing NULL parameter:\n{stdout}");
            assert!(stdout.contains("INTEGER"), "missing SM2Cipher INTEGER:\n{stdout}");
            assert!(stdout.contains("OCTET STRING"), "missing SM2Cipher OCTET STRING:\n{stdout}");
            assert!(stdout.contains("BIT STRING"), "missing BIT STRING:\n{stdout}");
            println!("OpenSSL asn1parse output:\n{stdout}");
        }
    }
}
