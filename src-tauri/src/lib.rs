use gmt0009_core::{
    decode_der_input, generate_sm2_enveloped_key,
    generate_test_keypair as core_generate_test_keypair, parse_sm2_enveloped_key,
    verify_sm2_enveloped_key, EnvelopedKeyResult, GenerateOptions, GeneratedTestKeypair,
    ParsedEnvelopedKey, VerifyResult,
};
use serde::Serialize;
use tauri_plugin_dialog::{DialogExt, FilePath};

#[derive(Debug, Serialize)]
pub struct OpenedDerFile {
    pub path: String,
    pub filename: String,
    pub size: usize,
    pub content_mode: String,
    pub text: String,
    pub der_hex: String,
}

#[tauri::command]
fn generate_test_keypair() -> Result<GeneratedTestKeypair, String> {
    core_generate_test_keypair().map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_enveloped_key(
    ext_x_hex: String,
    ext_y_hex: String,
    options: GenerateOptions,
) -> Result<EnvelopedKeyResult, String> {
    generate_sm2_enveloped_key(&ext_x_hex, &ext_y_hex, options).map_err(|e| e.to_string())
}

#[tauri::command]
fn parse_enveloped_key(input: String) -> Result<ParsedEnvelopedKey, String> {
    let der = decode_der_input(&input).map_err(|e| e.to_string())?;
    parse_sm2_enveloped_key(&der).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_enveloped_key(
    input: String,
    ext_private_key_hex: String,
) -> Result<VerifyResult, String> {
    let der = decode_der_input(&input).map_err(|e| e.to_string())?;
    verify_sm2_enveloped_key(&der, &ext_private_key_hex).map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_der_file(
    app: tauri::AppHandle,
    der_hex: String,
    default_filename: String,
) -> Result<Option<String>, String> {
    let cleaned: String = der_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&cleaned).map_err(|e| format!("无效的 DER Hex 数据: {e}"))?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("保存 SM2EnvelopedKey DER 文件")
        .set_file_name(&default_filename)
        .add_filter("DER 密钥文件", &["der", "key", "bin"])
        .save_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let chosen = rx
        .await
        .map_err(|_| "保存对话框意外中断".to_string())?;

    let Some(file_path) = chosen else {
        return Ok(None);
    };

    let path = match file_path {
        FilePath::Path(p) => p,
        FilePath::Url(u) => u
            .to_file_path()
            .map_err(|_| "不支持的目标路径 URL".to_string())?,
    };

    std::fs::write(&path, &bytes).map_err(|e| format!("写入文件失败: {e}"))?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command]
async fn open_der_file(app: tauri::AppHandle) -> Result<Option<OpenedDerFile>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("打开 SM2EnvelopedKey DER / PEM / Hex 文件")
        .add_filter("密钥文件", &["der", "key", "bin", "pem", "txt"])
        .pick_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let chosen = rx
        .await
        .map_err(|_| "打开对话框意外中断".to_string())?;

    let Some(file_path) = chosen else {
        return Ok(None);
    };

    let path = match file_path {
        FilePath::Path(p) => p,
        FilePath::Url(u) => u
            .to_file_path()
            .map_err(|_| "不支持的文件路径 URL".to_string())?,
    };

    let bytes = std::fs::read(&path).map_err(|e| format!("读取文件失败: {e}"))?;
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    // If raw binary DER (starts with SEQUENCE 0x30) or non-UTF8, treat as binary DER.
    let (content_mode, text, der_hex) = if bytes.first() == Some(&0x30) {
        let hex_str = hex::encode_upper(&bytes);
        ("binary_der".to_string(), hex_str.clone(), hex_str)
    } else if let Ok(s) = std::str::from_utf8(&bytes) {
        let trimmed = s.trim();
        match decode_der_input(trimmed) {
            Ok(decoded) => (
                "encoded_text".to_string(),
                trimmed.to_string(),
                hex::encode_upper(decoded),
            ),
            Err(_) => ("text".to_string(), trimmed.to_string(), String::new()),
        }
    } else {
        let hex_str = hex::encode_upper(&bytes);
        ("binary_der".to_string(), hex_str.clone(), hex_str)
    };

    Ok(Some(OpenedDerFile {
        path: path.display().to_string(),
        filename,
        size: bytes.len(),
        content_mode,
        text,
        der_hex,
    }))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            generate_test_keypair,
            generate_enveloped_key,
            parse_enveloped_key,
            verify_enveloped_key,
            save_der_file,
            open_der_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
