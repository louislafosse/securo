use securo::client::crypto::SecuroClient;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use securo::client::crypto::EncryptedResponse;

#[cfg(target_os = "linux")]
#[inline(always)]
pub fn detect_from_procfs() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let tracer_pid = status.lines().find(|line| line.starts_with("TracerPid:"));
        if let Some(tracer_pid) = tracer_pid
            && let Some(pid) = tracer_pid.split(':').nth(1) {
                let pid = pid.trim();
                if pid != "0" {
                    return true;
                }
            }
    }
    false
}

pub fn get_machine_id() -> Result<String, Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    {
        let machine_id = std::fs::read_to_string("/etc/machine-id")?;
        Ok(machine_id.trim().to_string())
    }
    #[cfg(target_os = "windows")]
    {
        let machine_id = {
            use winreg::enums::HKEY_LOCAL_MACHINE;
            use winreg::RegKey;
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let key = hklm.open_subkey("SOFTWARE\\Microsoft\\Cryptography")?;
            key.get_value("MachineGuid")?
        };
        Ok(machine_id)
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()?;
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.contains("IOPlatformUUID"))
            .and_then(|l| l.split('"').nth(3))
            .map(str::to_string)
            .ok_or_else(|| "IOPlatformUUID not found".into())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err("get_machine_id is not implemented for this platform".into())
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub async fn report_debugger_detection(
    client: &reqwest::Client,
    crypto: &SecuroClient,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::warn!("Debugger detected! Reporting to server...");
    
    let session_id = crypto.get_session_id()
        .ok_or("Session ID not set")?;

    // No hwid here: the server bans the machine bound to this session at auth time.
    let encrypted_req = crypto.encrypt_request(session_id, serde_json::json!({}))?;

    let resp = client
        .post("https://127.0.0.1:8443/api/report")
        .json(&encrypted_req)
        .send()
        .await?;
    
    if resp.status().is_success() {
        let encrypted_resp: EncryptedResponse = resp.json().await?;
        let _response_data = crypto.decrypt_response(&encrypted_resp)?;
        tracing::info!("✅ Debugger report sent successfully");
    } else {
        tracing::error!("Failed to report debugger: Status {}", resp.status());
    }
    
    Ok(())
}

/// No detection method is wired up here yet: say so once rather than looping silently.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub async fn debugger_monitor_task(
    _client: reqwest::Client,
    _crypto: SecuroClient,
    _hwid: String,
) {
    tracing::warn!("Debugger detection is not implemented on this platform - monitor disabled");
}

/// Background task to continuously monitor for debuggers
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub async fn debugger_monitor_task(
    client: reqwest::Client,
    crypto: SecuroClient,
    hwid: String,
) {
    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    
    loop {
        interval.tick().await;
        
        #[cfg(target_os = "linux")]
        {
            if detect_from_procfs() {
                tracing::warn!("Debugger detected via /proc/self/status!");
                
                // Report to server
                if let Err(e) = report_debugger_detection(&client, &crypto).await {
                    tracing::error!("Failed to report debugger: {}", e);
                } else {
                    tracing::warn!("Machine ID {} has been banned by server", hwid);
                    tracing::error!("Terminating client due to debugger detection");
                    std::process::exit(1);
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            if unsafe { winapi::um::debugapi::IsDebuggerPresent() } != 0 {
                tracing::warn!("Debugger detected via IsDebuggerPresent!");
                
                // Report to server
                if let Err(e) = report_debugger_detection(&client, &crypto).await {
                    tracing::error!("Failed to report debugger: {}", e);
                } else {
                    tracing::warn!("Machine ID {} has been banned by server", hwid);
                    tracing::error!("Terminating client due to debugger detection");
                    std::process::exit(1);
                }
            }
        }
    }
}
