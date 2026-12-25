use super::bridge::BridgeState;
use crate::domain::approval::{ApprovalSnapshot, ApprovalSubmission, ApprovalView};
use tauri::State;

#[tauri::command]
pub fn approval_pending(state: State<'_, BridgeState>) -> Result<Vec<ApprovalView>, String> {
    state.approval_registry().pending()
}

#[tauri::command]
pub fn approval_snapshot(state: State<'_, BridgeState>) -> Result<ApprovalSnapshot, String> {
    state.approval_registry().snapshot()
}

#[tauri::command]
pub fn approval_submit(
    state: State<'_, BridgeState>,
    submission: ApprovalSubmission,
) -> Result<(), String> {
    state.approval_registry().submit(submission)
}
