mod scanner;

use scanner::{LocalScanResult, read_local_source, run_local_audit};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseStatus {
    pub authenticated: bool,
    pub tier: String,
    pub user_email: Option<String>,
    pub offline_mode: bool,
}

#[tauri::command]
async fn scan_local_path(target_path: String) -> Result<LocalScanResult, String> {
    tauri::async_runtime::spawn_blocking(move || run_local_audit(&target_path))
        .await
        .map_err(|e| format!("Worker panic: {}", e))?
}

#[tauri::command]
fn read_local_file(root_path: String, rel_path: String) -> Result<String, String> {
    read_local_source(&root_path, &rel_path)
}

#[tauri::command]
fn save_report_file(output_path: String, content: String) -> Result<String, String> {
    fs::write(&output_path, content).map_err(|e| format!("Failed to save report: {}", e))?;
    Ok(output_path)
}

/// Verifies NoBait PRO/MAX subscription token against nobait.org/api/v1/audit/quota.
/// Zero source code or file paths are ever transmitted.
#[tauri::command]
async fn verify_nobait_license(token: String) -> Result<LicenseStatus, String> {
    let trimmed = token.trim().to_string();
    if trimmed.is_empty() {
        return Ok(LicenseStatus {
            authenticated: false,
            tier: "FREE".to_string(),
            user_email: None,
            offline_mode: true,
        });
    }
    let client = reqwest::Client::new();
    let resp = client
        .get("https://nobait.org/api/v1/audit/quota")
        .header("Authorization", format!("Bearer {}", trimmed))
        .send()
        .await
        .map_err(|e| format!("Network error contacting nobait.org: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("License check failed with HTTP {}", resp.status()));
    }

    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    Ok(LicenseStatus {
        authenticated: body
            .get("authenticated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        tier: body
            .get("tier")
            .and_then(|v| v.as_str())
            .unwrap_or("FREE")
            .to_string(),
        user_email: body
            .get("userEmail")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        offline_mode: false,
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan_local_path,
            read_local_file,
            save_report_file,
            verify_nobait_license
        ])
        .run(tauri::generate_context!())
        .expect("error while running NoBait Audit Desktop");
}
