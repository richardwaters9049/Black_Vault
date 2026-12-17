// Diagnostic messages are compiled out of optimised release binaries.
macro_rules! debug_trace {
    ($($arg:tt)*) => {{
        #[cfg(debug_assertions)]
        { eprintln!($($arg)*); }
        #[cfg(not(debug_assertions))]
        { let _ = (); }
    }};
}

use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::Manager;
use tauri_plugin_dialog::DialogExt;

#[derive(Default)]
pub struct PickerState(Mutex<()>);

// Only Tauri native drag events may populate this state. JS never supplies a path.
#[derive(Default)]
pub struct DroppedFileState(pub Mutex<Option<PathBuf>>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopInfo {
    app_name: &'static str,
    version: &'static str,
    platform: &'static str,
    architecture: &'static str,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SelectedFile {
    name: String,
    size_bytes: u64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct NativeError {
    code: &'static str,
    message: &'static str,
}

impl NativeError {
    fn unavailable() -> Self {
        Self {
            code: "file_unavailable",
            message: "The selected file is no longer available or its details cannot be accessed.",
        }
    }
}

#[tauri::command]
pub fn get_desktop_info() -> DesktopInfo {
    DesktopInfo {
        app_name: "Black Vault",
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
    }
}

// Only a native drag event supplies this path. JavaScript cannot request arbitrary paths.
// This reads filesystem metadata, never file contents, and never persists the selection.
fn describe_selection(path: &Path) -> Result<SelectedFile, NativeError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| NativeError::unavailable())?;
    if !metadata.is_file() {
        return Err(NativeError {
            code: "not_a_file",
            message: "Select a regular file rather than a folder or device.",
        });
    }
    if metadata.len() > crate::file_crypto::MAX_FILE_BYTES {
        return Err(NativeError {
            code: "file_too_large",
            message: "Files must not exceed 5 MiB.",
        });
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(NativeError {
            code: "invalid_filename",
            message: "The filename cannot be displayed as Unicode.",
        })?;
    Ok(SelectedFile {
        name: name.to_owned(),
        size_bytes: metadata.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/round-trip.txt")
    }
    #[test]
    fn metadata_contract_contains_only_a_name_and_exact_size() {
        let path = fixture();
        assert_eq!(
            serde_json::to_value(describe_selection(&path).unwrap()).unwrap(),
            json!({
                "name": "round-trip.txt", "sizeBytes": fs::metadata(path).unwrap().len(),
            })
        );
    }
    #[test]
    fn missing_files_and_directories_are_rejected_without_leaking_paths() {
        let error = describe_selection(&fixture().join("missing")).unwrap_err();
        assert_eq!(error.code, "file_unavailable");
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("round-trip")
        );
        assert_eq!(
            describe_selection(fixture().parent().unwrap())
                .unwrap_err()
                .code,
            "not_a_file"
        );
    }
    #[test]
    fn staged_metadata_rejects_oversized_files_and_symlinks() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("large.txt");
        fs::File::create(&path)
            .unwrap()
            .set_len(crate::file_crypto::MAX_FILE_BYTES + 1)
            .unwrap();
        assert_eq!(
            describe_selection(&path).unwrap_err().code,
            "file_too_large"
        );
        #[cfg(unix)]
        {
            let link = temporary.path().join("link.txt");
            std::os::unix::fs::symlink(fixture(), &link).unwrap();
            assert_eq!(describe_selection(&link).unwrap_err().code, "not_a_file");
        }
    }

    #[test]
    fn desktop_info_contract_matches_the_typescript_field_names() {
        assert_eq!(
            serde_json::to_value(get_desktop_info()).unwrap(),
            json!({
                "appName": "Black Vault", "version": env!("CARGO_PKG_VERSION"),
                "platform": std::env::consts::OS, "architecture": std::env::consts::ARCH,
            })
        );
    }
    #[test]
    fn ipc_allows_only_the_main_local_window() {
        let temporary = tempfile::tempdir().unwrap();
        let mut context = crate::context();
        // The IPC policy is under test here, not Windows executable icon loading.
        // Tauri's mock runtime does not need the packaged application's icon resource.
        context.set_default_window_icon(None);
        let app = tauri::test::mock_builder()
            .manage(crate::vault::VaultStore::new(
                temporary.path().join("vaults"),
            ))
            .manage(
                crate::contact_commands::ContactState::load_with_store(
                    crate::contacts::ContactStore::with_key_store(
                        temporary.path().join("contacts"),
                        std::sync::Arc::new(crate::test_support::MemoryIntegrityStore::default()),
                    ),
                )
                .unwrap(),
            )
            .invoke_handler(tauri::generate_handler![
                get_desktop_info,
                list_vaults,
                crate::contact_commands::list_contacts
            ])
            .build(context)
            .unwrap();
        #[cfg(windows)]
        let local_origin = "http://tauri.localhost";
        #[cfg(not(windows))]
        let local_origin = "tauri://localhost";

        for (label, origin, allowed) in [
            ("main", local_origin, true),
            ("other", local_origin, false),
            ("main", "https://example.com", false),
        ] {
            let window = app.get_webview_window(label).unwrap_or_else(|| {
                tauri::WebviewWindowBuilder::new(&app, label, Default::default())
                    .build()
                    .unwrap()
            });
            for command in ["get_desktop_info", "list_vaults", "list_contacts"] {
                let result = tauri::test::get_ipc_response(
                    &window,
                    tauri::webview::InvokeRequest {
                        cmd: command.into(),
                        callback: tauri::ipc::CallbackFn(0),
                        error: tauri::ipc::CallbackFn(1),
                        url: origin.parse().unwrap(),
                        body: tauri::ipc::InvokeBody::default(),
                        headers: Default::default(),
                        invoke_key: tauri::test::INVOKE_KEY.to_string(),
                    },
                );
                if result.is_ok() != allowed {
                    eprintln!(
                        "IPC diagnostic: command={command} label={label} origin={origin} result={result:?}"
                    );
                }
                assert_eq!(
                    result.is_ok(),
                    allowed,
                    "Unexpected {command} IPC access for {label}"
                );
                if allowed {
                    let value = result.unwrap().deserialize::<serde_json::Value>().unwrap();
                    if command == "get_desktop_info" {
                        assert_eq!(value["appName"], "Black Vault");
                    } else {
                        assert_eq!(value, json!([]));
                    }
                }
            }
        }
    }
}

#[tauri::command]
pub fn list_vaults(
    store: tauri::State<'_, crate::vault::VaultStore>,
) -> Result<Vec<crate::vault::VaultSummary>, crate::vault::VaultError> {
    store.list()
}

#[tauri::command]
pub fn create_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    name: String,
    password: String,
) -> Result<crate::vault::VaultSummary, crate::vault::VaultError> {
    store.create(name, password)
}

#[tauri::command]
pub fn unlock_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    vault_id: String,
    password: String,
) -> Result<crate::vault::VaultSummary, crate::vault::VaultError> {
    store.unlock(vault_id, password)
}

#[tauri::command]
pub fn lock_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    dropped: tauri::State<'_, DroppedFileState>,
) -> Result<(), crate::vault::VaultError> {
    // A poisoned drop state is unusable, but must not prevent clearing the active vault key.
    if let Ok(mut pending) = dropped.0.lock() {
        *pending = None;
    }
    store.lock()
}

#[tauri::command]
pub fn describe_dropped_file(
    dropped: tauri::State<'_, DroppedFileState>,
) -> Result<SelectedFile, NativeError> {
    debug_trace!("[vault-drop][rust] describe_dropped_file invoked");
    let guard = dropped.0.lock().map_err(|_| {
        debug_trace!("[vault-drop][rust][error] pending file mutex poisoned");
        NativeError::unavailable()
    })?;
    let path = guard.as_ref().ok_or_else(|| {
        debug_trace!("[vault-drop][rust][error] no pending native file");
        NativeError::unavailable()
    })?;
    let result = describe_selection(path);
    match &result {
        Ok(file) => {
            let _ = &file;
            debug_trace!(
                "[vault-drop][rust] metadata accepted size_bytes={} (filename redacted)",
                file.size_bytes
            );
        }
        Err(error) => {
            let _ = &error;
            debug_trace!(
                "[vault-drop][rust][error] metadata rejected code={}",
                error.code
            );
        }
    }
    result
}

#[tauri::command]
pub async fn import_dropped_file(
    app: tauri::AppHandle,
) -> Result<crate::file_crypto::VaultFile, crate::vault::VaultError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<DroppedFileState>();
        let path = state
            .0
            .lock()
            .map_err(|_| crate::vault::VaultError::storage_error())?
            .take()
            .ok_or_else(crate::vault::VaultError::file_unavailable)?;
        app.state::<crate::vault::VaultStore>().import_path(&path)
    })
    .await
    .map_err(|_| crate::vault::VaultError::storage_error())?
}

#[tauri::command]
pub async fn import_vault_file(
    app: tauri::AppHandle,
) -> Result<Option<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    tauri::async_runtime::spawn_blocking(move || {
        let picker = app.state::<PickerState>();
        let _picker_guard = picker
            .0
            .try_lock()
            .map_err(|_| crate::vault::VaultError::picker_busy())?;
        // A path is never supplied by JavaScript. Selection and import occur in this command.
        let selected = app
            .dialog()
            .file()
            .set_title("Import into unlocked vault")
            .blocking_pick_file();
        let Some(selected) = selected else {
            return Ok(None);
        };
        let path = selected
            .into_path()
            .map_err(|_| crate::vault::VaultError::file_unavailable())?;
        app.state::<crate::vault::VaultStore>()
            .import_path(&path)
            .map(Some)
    })
    .await
    .map_err(|_| crate::vault::VaultError::storage_error())?
}

#[tauri::command]
pub fn import_example_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    example: String,
) -> Result<crate::file_crypto::VaultFile, crate::vault::VaultError> {
    store.import_example(&example)
}

#[tauri::command]
pub fn delete_locked_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    vault_id: String,
    confirmation: String,
) -> Result<(), crate::vault::VaultError> {
    crate::biometric::authorize_destructive_action()
        .map_err(|_| crate::vault::VaultError::destructive_auth_required())?;
    store.delete_locked(&vault_id, &confirmation)
}

#[tauri::command]
pub fn list_vault_files(
    store: tauri::State<'_, crate::vault::VaultStore>,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.list_files()
}

#[tauri::command]
pub fn list_nested_vaults(
    store: tauri::State<'_, crate::vault::VaultStore>,
) -> Result<Vec<crate::vault::NestedVaultSummary>, crate::vault::VaultError> {
    store.list_nested_vaults()
}
#[tauri::command]
pub fn lock_selected_files(
    store: tauri::State<'_, crate::vault::VaultStore>,
    name: String,
    password: String,
    file_ids: Vec<String>,
) -> Result<crate::vault::NestedVaultSummary, crate::vault::VaultError> {
    store.lock_selected_files(name, password, file_ids)
}
#[tauri::command]
pub fn unlock_nested_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.unlock_nested_vault(&nested_id, password)
}

#[tauri::command]
pub fn create_nested_text_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
    name: String,
    content: String,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.create_nested_text_file(&nested_id, password, name, content)
}

#[tauri::command]
pub fn transfer_parent_file_to_nested(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
    file_id: String,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.transfer_parent_file_to_nested(&nested_id, password, &file_id)
}

#[tauri::command]
pub fn manage_nested_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
    file_id: String,
    action: String,
    name: Option<String>,
    content: Option<String>,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.manage_nested_file(&nested_id, password, &file_id, &action, name, content)
}

#[tauri::command]
pub fn read_nested_text_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
    file_id: String,
) -> Result<String, crate::vault::VaultError> {
    store.read_nested_text_file(&nested_id, password, &file_id)
}

#[tauri::command]
pub fn restore_nested_vault(
    store: tauri::State<'_, crate::vault::VaultStore>,
    nested_id: String,
    password: String,
) -> Result<Vec<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    store.restore_nested_vault(&nested_id, password)
}

#[tauri::command]
pub fn create_vault_text_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    name: String,
    content: String,
) -> Result<crate::file_crypto::VaultFile, crate::vault::VaultError> {
    store.create_text_file(&name, &content)
}

#[tauri::command]
pub fn read_vault_text_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    file_id: String,
) -> Result<String, crate::vault::VaultError> {
    store.read_text_file(&file_id)
}

#[tauri::command]
pub fn update_vault_text_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    file_id: String,
    name: String,
    content: String,
) -> Result<crate::file_crypto::VaultFile, crate::vault::VaultError> {
    store.update_text_file(&file_id, &name, &content)
}

#[tauri::command]
pub fn delete_vault_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    file_id: String,
) -> Result<(), crate::vault::VaultError> {
    store.delete_vault_file(&file_id)
}

#[tauri::command]
pub fn decrypt_vault_file(
    store: tauri::State<'_, crate::vault::VaultStore>,
    file_id: String,
) -> Result<crate::file_crypto::VaultFile, crate::vault::VaultError> {
    store.decrypt_in_vault(&file_id)
}

#[tauri::command]
pub async fn export_vault_file(
    app: tauri::AppHandle,
    file_id: String,
) -> Result<Option<crate::file_crypto::VaultFile>, crate::vault::VaultError> {
    if !crate::file_crypto::valid_id(&file_id) {
        return Err(crate::vault::VaultError::file_invalid());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let picker = app.state::<PickerState>();
        let _picker_guard = picker
            .0
            .try_lock()
            .map_err(|_| crate::vault::VaultError::picker_busy())?;
        // The user chooses an explicit new destination; existing files are never overwritten.
        let selected = app
            .dialog()
            .file()
            .set_title("Export decrypted file (choose a new filename)")
            .set_file_name(format!("{file_id}.export"))
            .blocking_save_file();
        let Some(selected) = selected else {
            return Ok(None);
        };
        let path = selected
            .into_path()
            .map_err(|_| crate::vault::VaultError::file_unavailable())?;
        app.state::<crate::vault::VaultStore>()
            .export_path(&file_id, &path)
            .map(Some)
    })
    .await
    .map_err(|_| crate::vault::VaultError::storage_error())?
}
