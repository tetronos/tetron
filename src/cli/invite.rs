//! CLI invite-key handlers: create/list/revoke single-use invite keys.

use crate::*;

/// What `tetron invite <network> create` prints. With `key_only` it is the bare
/// key, so the output can be saved to a file as it is (INVITE-KEY-ONLY-001).
fn invite_created_text(key: &str, id: &str, expires_at: Option<u64>, key_only: bool) -> String {
    if key_only {
        return format!("{key}\n");
    }
    let expiry = expires_at
        .map(|ts| format!("  expires  unix:{ts}"))
        .unwrap_or_default();
    format!("\n  invite key  {key}\n  invite id   {id}{expiry}\n\n  share: tetron join {key}\n")
}

/// Dispatch the `tetron invite <network> <action>` command.
pub(crate) async fn ipc_invite(network: &str, action: InviteAction) -> Result<()> {
    let key_only = matches!(action, InviteAction::Create { key_only: true, .. });
    // `--json` is global, and clap does not see a conflict when it comes before
    // the subcommand, so check here, before an invite is created.
    if key_only && json_enabled() {
        anyhow::bail!("--key-only and --json exclude each other; use one of them");
    }
    let req = match action {
        InviteAction::Create { expires, .. } => ipc::IpcMessage::InviteCreate {
            network: network.to_string(),
            expires,
        },
        InviteAction::List => ipc::IpcMessage::InviteList {
            network: network.to_string(),
        },
        InviteAction::Revoke { invite_id } => ipc::IpcMessage::InviteRevoke {
            network: network.to_string(),
            invite_id,
        },
    };
    let mut stream = ipc::connect().await?;
    ipc::send(&mut stream, req).await?;
    match ipc::recv(&mut stream).await? {
        ipc::IpcMessage::InviteCreated {
            invite_key,
            invite_id,
            expires_at,
        } => {
            if json_enabled() {
                print_json(&serde_json::json!({
                    "invite_key": invite_key,
                    "invite_id": invite_id,
                    "expires_at": expires_at,
                }));
            } else {
                print!(
                    "{}",
                    invite_created_text(&invite_key, &invite_id, expires_at, key_only)
                );
            }
        }
        ipc::IpcMessage::InviteListResponse { invites } => {
            if json_enabled() {
                print_json(&serde_json::json!(
                    invites
                        .iter()
                        .map(|i| serde_json::json!({
                            "id": i.id,
                            "created_at": i.created_at,
                            "expires_at": i.expires_at,
                            "revoked": i.revoked,
                        }))
                        .collect::<Vec<_>>()
                ));
            } else if invites.is_empty() {
                println!("\n  (no invites)\n");
            } else {
                let rows: Vec<Vec<String>> = invites
                    .iter()
                    .map(|i| {
                        let status = if i.revoked {
                            "revoked".to_string()
                        } else if i.expires_at > 0 && i.expires_at <= crate::membership::now_secs()
                        {
                            "expired".to_string()
                        } else {
                            "active".to_string()
                        };
                        vec![i.id.clone(), status, i.created_at.to_string()]
                    })
                    .collect();
                println!();
                print!("{}", table(&["id", "status", "created"], rows, 2));
                println!();
            }
        }
        ipc::IpcMessage::Ok { message } => println!("{}", message),
        ipc::IpcMessage::Error { message } => {
            print_error("error", &message, None);
            std::process::exit(1);
        }
        other => eprintln!("Unexpected response: {:?}", other),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // INVITE-KEY-ONLY-001: exactly what `tetron join --invite-file` accepts.
    #[test]
    fn key_only_output_is_the_bare_key() {
        let out = invite_created_text("KEY", "id", Some(5), true);
        assert_eq!(out, "KEY\n");
        assert_eq!(
            crate::invite::read_invite(out.as_bytes(), "file").unwrap(),
            "KEY"
        );
    }

    #[test]
    fn default_output_is_unchanged() {
        assert_eq!(
            invite_created_text("KEY", "id", Some(5), false),
            "\n  invite key  KEY\n  invite id   id  expires  unix:5\n\n  share: tetron join KEY\n"
        );
        assert!(!invite_created_text("KEY", "id", None, false).contains("expires"));
    }
}
