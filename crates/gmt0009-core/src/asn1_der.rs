use serde::Serialize;
use thiserror::Error;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DerError {
    #[error("DER 数据为空或意外截断")]
    Truncated,
    #[error("不支持不定长编码 (BER indefinite length)")]
    IndefiniteLength,
    #[error("非法长度编码 (保留值 0xFF 或非最短 DER 长度)")]
    InvalidLength,
    #[error("标签不匹配: 期望 0x{expected:02X}，实际 0x{actual:02X}")]
    UnexpectedTag { expected: u8, actual: u8 },
    #[error("DER 末尾存在多余字节 ({0} 字节)")]
    TrailingBytes(usize),
    #[error("非法 OID 编码: {0}")]
    InvalidOid(String),
    #[error("非法 BIT STRING 编码: {0}")]
    InvalidBitString(String),
    #[error("非法正整数 INTEGER 编码: {0}")]
    InvalidInteger(String),
    #[error("SM2EnvelopedKey 结构不完整: {0}")]
    InvalidStructure(String),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Asn1Node {
    pub label: String,
    pub tag_hex: String,
    pub tag_name: String,
    pub offset: usize,
    pub header_len: usize,
    pub value_len: usize,
    pub total_len: usize,
    pub value_summary: String,
    pub value_hex: String,
    pub children: Vec<Asn1Node>,
}

/// Encode DER definite length in minimal canonical form.
pub fn encode_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let sig = &bytes[first_non_zero..];
        out.push(0x80 | (sig.len() as u8));
        out.extend_from_slice(sig);
    }
}

/// Encode a single Tag-Length-Value element.
pub fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 10);
    out.push(tag);
    encode_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Encode an ASN.1 SEQUENCE (0x30) wrapping already-encoded child TLVs.
pub fn encode_sequence(children_bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_SEQUENCE, children_bytes)
}

/// Encode an ASN.1 OBJECT IDENTIFIER (0x06) per X.690 §8.19.
pub fn encode_oid(arcs: &[u64]) -> Result<Vec<u8>, DerError> {
    if arcs.len() < 2 {
        return Err(DerError::InvalidOid("OID 至少需要 2 个弧".into()));
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(DerError::InvalidOid("前两个弧超出 X.690 允许范围".into()));
    }
    let mut value = Vec::new();
    encode_base128(&mut value, arcs[0] * 40 + arcs[1]);
    for &arc in &arcs[2..] {
        encode_base128(&mut value, arc);
    }
    Ok(encode_tlv(TAG_OID, &value))
}

fn encode_base128(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    i -= 1;
    buf[i] = (v & 0x7F) as u8;
    v >>= 7;
    while v > 0 {
        i -= 1;
        buf[i] = 0x80 | ((v & 0x7F) as u8);
        v >>= 7;
    }
    out.extend_from_slice(&buf[i..]);
}

/// Encode ASN.1 NULL (05 00).
pub fn encode_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

/// Encode an octet-aligned ASN.1 BIT STRING (unused bits = 0x00).
pub fn encode_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(bytes.len() + 1);
    value.push(0x00);
    value.extend_from_slice(bytes);
    encode_tlv(TAG_BIT_STRING, &value)
}

/// Read one strict canonical DER TLV.
/// Returns `(tag, header_len, value, rest)`.
pub fn read_tlv(input: &[u8]) -> Result<(u8, usize, &[u8], &[u8]), DerError> {
    if input.len() < 2 {
        return Err(DerError::Truncated);
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else if len_byte == 0x80 {
        return Err(DerError::IndefiniteLength);
    } else if len_byte == 0xFF {
        return Err(DerError::InvalidLength);
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if input.len() < 2 + num_bytes {
            return Err(DerError::Truncated);
        }
        if num_bytes > std::mem::size_of::<usize>() {
            return Err(DerError::InvalidLength);
        }
        // Minimal DER length: no redundant leading zero byte.
        if input[2] == 0x00 {
            return Err(DerError::InvalidLength);
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = len
                .checked_shl(8)
                .and_then(|x| x.checked_add(b as usize))
                .ok_or(DerError::InvalidLength)?;
        }
        // Minimal DER length: must not use long form for lengths < 128.
        if len < 128 {
            return Err(DerError::InvalidLength);
        }
        (2 + num_bytes, len)
    };

    let end = header_len
        .checked_add(value_len)
        .ok_or(DerError::InvalidLength)?;
    if input.len() < end {
        return Err(DerError::Truncated);
    }
    Ok((tag, header_len, &input[header_len..end], &input[end..]))
}

pub fn expect_tag(input: &[u8], expected: u8) -> Result<(usize, &[u8], &[u8]), DerError> {
    let (actual, header_len, value, rest) = read_tlv(input)?;
    if actual != expected {
        return Err(DerError::UnexpectedTag { expected, actual });
    }
    Ok((header_len, value, rest))
}

/// Decode an ASN.1 OID value into dotted decimal notation.
pub fn decode_oid(value: &[u8]) -> Result<String, DerError> {
    if value.is_empty() {
        return Err(DerError::InvalidOid("OID 内容为空".into()));
    }
    let mut arcs = Vec::new();
    let mut idx = 0usize;
    let first = decode_subid(value, &mut idx)?;
    if first < 40 {
        arcs.push(0);
        arcs.push(first);
    } else if first < 80 {
        arcs.push(1);
        arcs.push(first - 40);
    } else {
        arcs.push(2);
        arcs.push(first - 80);
    }
    while idx < value.len() {
        arcs.push(decode_subid(value, &mut idx)?);
    }
    Ok(arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

fn decode_subid(bytes: &[u8], idx: &mut usize) -> Result<u64, DerError> {
    if *idx >= bytes.len() {
        return Err(DerError::InvalidOid("OID 子标识截断".into()));
    }
    // Minimal base-128 encoding forbids a leading 0x80 byte.
    if bytes[*idx] == 0x80 {
        return Err(DerError::InvalidOid("OID 存在非最短前导 0x80".into()));
    }
    let mut acc = 0u64;
    loop {
        if *idx >= bytes.len() {
            return Err(DerError::InvalidOid("OID 子标识未结束".into()));
        }
        let b = bytes[*idx];
        *idx += 1;
        acc = acc
            .checked_shl(7)
            .and_then(|x| x.checked_add((b & 0x7F) as u64))
            .ok_or_else(|| DerError::InvalidOid("OID 数值溢出".into()))?;
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
    }
}

/// Decode an octet-aligned ASN.1 BIT STRING (requiring unused_bits == 0).
pub fn decode_bit_string(value: &[u8]) -> Result<&[u8], DerError> {
    if value.is_empty() {
        return Err(DerError::InvalidBitString("BIT STRING 内容为空".into()));
    }
    if value[0] != 0x00 {
        return Err(DerError::InvalidBitString(format!(
            "期望 unused bits 为 0，实际为 {}",
            value[0]
        )));
    }
    Ok(&value[1..])
}

/// Validate a canonical DER non-negative INTEGER and return its unsigned big-endian bytes.
pub fn decode_positive_integer(value: &[u8]) -> Result<Vec<u8>, DerError> {
    if value.is_empty() {
        return Err(DerError::InvalidInteger("INTEGER 内容为空".into()));
    }
    if (value[0] & 0x80) != 0 {
        return Err(DerError::InvalidInteger("INTEGER 为负数".into()));
    }
    if value.len() > 1 && value[0] == 0x00 && (value[1] & 0x80) == 0 {
        return Err(DerError::InvalidInteger("INTEGER 存在多余前导 0x00".into()));
    }
    if value.len() > 1 && value[0] == 0x00 {
        Ok(value[1..].to_vec())
    } else {
        Ok(value.to_vec())
    }
}

fn tag_display_name(tag: u8) -> String {
    match tag {
        TAG_INTEGER => "INTEGER".into(),
        TAG_BIT_STRING => "BIT STRING".into(),
        TAG_OCTET_STRING => "OCTET STRING".into(),
        TAG_NULL => "NULL".into(),
        TAG_OID => "OBJECT IDENTIFIER".into(),
        TAG_SEQUENCE => "SEQUENCE".into(),
        _ => format!("TAG 0x{tag:02X}"),
    }
}

fn friendly_oid_label(oid: &str) -> String {
    match oid {
        "1.2.156.10197.1.104.1" => format!("{oid} (SM4-ECB)"),
        "1.2.156.10197.1.104" => format!("{oid} (SM4)"),
        "1.2.156.10197.1.301" => format!("{oid} (SM2)"),
        "1.2.156.10197.1.401" => format!("{oid} (SM3)"),
        _ => oid.to_string(),
    }
}

fn truncate_hex(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

fn node_basic(label: &str, tag: u8, offset: usize, header_len: usize, value: &[u8]) -> Asn1Node {
    Asn1Node {
        label: label.to_string(),
        tag_hex: format!("0x{tag:02X}"),
        tag_name: tag_display_name(tag),
        offset,
        header_len,
        value_len: value.len(),
        total_len: header_len + value.len(),
        value_summary: format!("{} 字节", value.len()),
        value_hex: if tag == TAG_SEQUENCE {
            String::new()
        } else {
            truncate_hex(value)
        },
        children: Vec::new(),
    }
}

/// Inspect a GM/T 0009-2012 `SM2EnvelopedKey` DER document into a semantically annotated ASN.1 tree.
pub fn inspect_sm2_enveloped_key(der: &[u8]) -> Result<Asn1Node, DerError> {
    let (root_hdr, root_val, root_rest) = expect_tag(der, TAG_SEQUENCE)?;
    if !root_rest.is_empty() {
        return Err(DerError::TrailingBytes(root_rest.len()));
    }

    let mut root_node = node_basic("SM2EnvelopedKey", TAG_SEQUENCE, 0, root_hdr, root_val);
    root_node.value_summary = "GM/T 0009-2012 密钥对保护数据 (4 个字段)".into();

    let mut cursor = root_val;
    let mut abs_offset = root_hdr;

    // 1. symAlgID AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }
    let (alg_hdr, alg_val, rest_after_alg) = expect_tag(cursor, TAG_SEQUENCE).map_err(|_| {
        DerError::InvalidStructure("缺少或非法的 symAlgID (AlgorithmIdentifier SEQUENCE)".into())
    })?;
    let mut alg_node = node_basic("symAlgID (AlgorithmIdentifier)", TAG_SEQUENCE, abs_offset, alg_hdr, alg_val);
    let mut alg_cur = alg_val;
    let mut alg_off = abs_offset + alg_hdr;

    let (oid_hdr, oid_val, alg_rest) = expect_tag(alg_cur, TAG_OID)
        .map_err(|_| DerError::InvalidStructure("symAlgID 缺少 algorithm OID".into()))?;
    let oid_str = decode_oid(oid_val)?;
    let mut oid_node = node_basic("algorithm", TAG_OID, alg_off, oid_hdr, oid_val);
    oid_node.value_summary = friendly_oid_label(&oid_str);
    alg_node.children.push(oid_node);
    alg_node.value_summary = friendly_oid_label(&oid_str);
    alg_off += oid_hdr + oid_val.len();
    alg_cur = alg_rest;

    if !alg_cur.is_empty() {
        let (p_tag, p_hdr, p_val, p_rest) = read_tlv(alg_cur)?;
        let mut p_node = node_basic("parameters", p_tag, alg_off, p_hdr, p_val);
        if p_tag == TAG_NULL && p_val.is_empty() {
            p_node.value_summary = "NULL (05 00)".into();
        }
        alg_node.children.push(p_node);
        if !p_rest.is_empty() {
            return Err(DerError::InvalidStructure("symAlgID 含多余参数字段".into()));
        }
    }
    root_node.children.push(alg_node);
    abs_offset += alg_hdr + alg_val.len();
    cursor = rest_after_alg;

    // 2. symEncryptedKey SM2Cipher ::= SEQUENCE { X, Y, HASH(32), CipherText }
    let (ct_hdr, ct_val, rest_after_ct) = expect_tag(cursor, TAG_SEQUENCE).map_err(|_| {
        DerError::InvalidStructure("缺少或非法的 symEncryptedKey (SM2Cipher SEQUENCE)".into())
    })?;
    let mut ct_node = node_basic("symEncryptedKey (SM2Cipher)", TAG_SEQUENCE, abs_offset, ct_hdr, ct_val);
    ct_node.value_summary = "SM2 公钥加密的对称密钥密文 (C1/C3/C2)".into();
    let mut ct_cur = ct_val;
    let mut ct_off = abs_offset + ct_hdr;

    // XCoordinate INTEGER
    let (x_hdr, x_val, r1) = expect_tag(ct_cur, TAG_INTEGER)
        .map_err(|_| DerError::InvalidStructure("SM2Cipher 缺少 XCoordinate INTEGER".into()))?;
    let x_unsigned = decode_positive_integer(x_val)?;
    let mut x_node = node_basic("XCoordinate (C1.x)", TAG_INTEGER, ct_off, x_hdr, x_val);
    x_node.value_summary = format!("{} 字节大端正整数", x_unsigned.len());
    ct_node.children.push(x_node);
    ct_off += x_hdr + x_val.len();
    ct_cur = r1;

    // YCoordinate INTEGER
    let (y_hdr, y_val, r2) = expect_tag(ct_cur, TAG_INTEGER)
        .map_err(|_| DerError::InvalidStructure("SM2Cipher 缺少 YCoordinate INTEGER".into()))?;
    let y_unsigned = decode_positive_integer(y_val)?;
    let mut y_node = node_basic("YCoordinate (C1.y)", TAG_INTEGER, ct_off, y_hdr, y_val);
    y_node.value_summary = format!("{} 字节大端正整数", y_unsigned.len());
    ct_node.children.push(y_node);
    ct_off += y_hdr + y_val.len();
    ct_cur = r2;

    // HASH OCTET STRING SIZE(32)
    let (h_hdr, h_val, r3) = expect_tag(ct_cur, TAG_OCTET_STRING)
        .map_err(|_| DerError::InvalidStructure("SM2Cipher 缺少 HASH OCTET STRING".into()))?;
    let mut h_node = node_basic("HASH (C3 / SM3)", TAG_OCTET_STRING, ct_off, h_hdr, h_val);
    h_node.value_summary = format!("SM3 杂凑值 ({} 字节)", h_val.len());
    ct_node.children.push(h_node);
    ct_off += h_hdr + h_val.len();
    ct_cur = r3;

    // CipherText OCTET STRING
    let (c_hdr, c_val, r4) = expect_tag(ct_cur, TAG_OCTET_STRING).map_err(|_| {
        DerError::InvalidStructure("SM2Cipher 缺少 CipherText OCTET STRING".into())
    })?;
    let mut c_node = node_basic("CipherText (C2)", TAG_OCTET_STRING, ct_off, c_hdr, c_val);
    c_node.value_summary = format!("对称密钥密文 ({} 字节，与明文等长)", c_val.len());
    ct_node.children.push(c_node);

    if !r4.is_empty() {
        return Err(DerError::InvalidStructure("SM2Cipher 含多余字段".into()));
    }
    root_node.children.push(ct_node);
    abs_offset += ct_hdr + ct_val.len();
    cursor = rest_after_ct;

    // 3. Sm2PublicKey BIT STRING (04 || X || Y)
    let (pub_hdr, pub_val, rest_after_pub) = expect_tag(cursor, TAG_BIT_STRING)
        .map_err(|_| DerError::InvalidStructure("缺少或非法的 Sm2PublicKey BIT STRING".into()))?;
    let pub_bytes = decode_bit_string(pub_val)?;
    let mut pub_node = node_basic("Sm2PublicKey", TAG_BIT_STRING, abs_offset, pub_hdr, pub_val);
    pub_node.value_summary = if pub_bytes.len() == 65 && pub_bytes[0] == 0x04 {
        "unused=0, 65 字节 (04 || X || Y)".into()
    } else {
        format!("unused=0, {} 字节", pub_bytes.len())
    };
    root_node.children.push(pub_node);
    abs_offset += pub_hdr + pub_val.len();
    cursor = rest_after_pub;

    // 4. Sm2EncryptedPrivateKey BIT STRING
    let (ep_hdr, ep_val, rest_after_ep) = expect_tag(cursor, TAG_BIT_STRING).map_err(|_| {
        DerError::InvalidStructure("缺少或非法的 Sm2EncryptedPrivateKey BIT STRING".into())
    })?;
    let ep_bytes = decode_bit_string(ep_val)?;
    let mut ep_node = node_basic(
        "Sm2EncryptedPrivateKey",
        TAG_BIT_STRING,
        abs_offset,
        ep_hdr,
        ep_val,
    );
    ep_node.value_summary = match ep_bytes.len() {
        32 => "unused=0, 32 字节 (SM4-ECB NoPadding 密文)".into(),
        48 => "unused=0, 48 字节 (SM4-ECB PKCS#7 填充密文)".into(),
        n => format!("unused=0, {n} 字节"),
    };
    root_node.children.push(ep_node);

    if !rest_after_ep.is_empty() {
        return Err(DerError::InvalidStructure("SM2EnvelopedKey 含多余字段".into()));
    }

    Ok(root_node)
}
