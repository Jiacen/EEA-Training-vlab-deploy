# SIEMENS SITRAIN — Eigen Unified Training Environment Deployment Kit (v3.4)

**English** | [简体中文](./README.zh-CN.md)

Standardized deployment and registration-free login solution for **Siemens Eigen Engineering Agent (TIA Portal)** across both **SITRAIN local classroom PCs / VMware VMs** and **Alibaba Cloud RemoteLab** environments.

- **Key Value**: Students directly use pre-bound Eigen training accounts without registering personal Siemens IDs, managed centrally through a single Gmail account with plus-addressing aliases (`+01`–`+26` for classrooms, `+vlab01`–`+vlab04` for RemoteLab).
- **4-Hour Timed Classroom Access & Whitelisted Email-OTP Console (New in `v3.4`)**: The local classroom password API stays **locked by default** to prevent off-site abuse if a VMware image is copied out of class. Before class, an allowlisted trainer signs into `https://<YOUR_HTTPS_DOMAIN>/classroom-admin` via a **6-digit single-use email code** (reusing the master Gmail SMTP, unlisted emails silently ignored) and clicks **Open 4 Hours** — all classroom VMs auto-fill seamlessly throughout the 4-hour window (including across VM/Eigen restarts), then auto-lock upon expiry or instant manual close.
- **Zero-Clipboard Password Protection**: Passwords are hosted exclusively on AWS and injected directly into `EigenEngineeringAgent.exe`'s verified `IsPassword == true` field via Windows UI Automation — **never copied to the Windows clipboard, never persisted on disk, and impossible to paste into Notepad**.
- **Complete Deployment & Operations Manual (PDF, v3.4)**:
  - **English**: [Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.4_EN.pdf](./Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.4_EN.pdf) *(7 chapters, fully desensitized, with HD UI screenshots & troubleshooting guide)*
  - **简体中文**: [Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf)
- **Direct Release Downloads (`v3.4`)**: [GitHub Releases v3.4](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.4)

---

## Architecture Overview

1. **Scenario A — Local Classroom PCs / VMware VMs**
   - **Gmail Routing**: Single regional master Gmail (`your-lab@gmail.com`) + aliases (`+01`..`+26`). Gmail filters route Siemens ID 2FA verification codes by classroom range directly to each regional trainer's corporate email — trainers receive codes directly in their corporate inbox without logging into the master Gmail.
   - **Single Golden VMware Image + Minimal Password Helper (`classroom-client/EigenClassroomHelper_v3.4.exe`)**: Maintain a single unified VMware image per region. Install the stealth helper once inside the golden image using the **exact same AWS domain & `MasterToken`**. When students open `EigenEngineeringAgent`, a minimal password-only card floats up (`••••••••••••` + **「自动填密」**), pulling the shared classroom password (`classroom_login_password`) from AWS and injecting it directly into Eigen without touching the clipboard.
   - **Timed Trainer Authorization Console (`/classroom-admin`)**: Locked by default (`classroom_require_window: true`). Trainers open `https://<YOUR_HTTPS_DOMAIN>/classroom-admin` on any phone or PC, verify via allowlisted email OTP (`classroom_admin_emails`), open a 4-hour authorization window (resettable to a fresh 4 hours on any subsequent click, or lockable immediately), and monitor live grant/block audit logs.
2. **Scenario B — Remote Cloud Lab (Alibaba Cloud ECS + Siemens RemoteLab)**
   - **AWS Ubuntu Server (`server.py` v3.4)**: Zero-dependency Python 3 service using Gmail IMAP IDLE + Gmail SMTP, OpenSSL verification of Alibaba Cloud IMDSv2 PKCS#7 hardware identity documents, owner UID allowlisting, cloud-hosted credential delivery, `/api/classroom/pwd`, and `/classroom-admin`.
   - **Windows VPS Helper (`vps-client/EigenVLabHelper_v3.3.exe`)**: Lightweight native .NET 4 stealth assistant (zero local passwords on disk). Automatically identifies the active seat via RemoteLab `GetUserInfo` (`pO_DNAME`) or signed Alibaba Cloud `image-id`, provides one-click email copy, zero-clipboard direct password auto-fill into `EigenEngineeringAgent`, and displays the 6-digit OTP within 2–10 seconds.

---

## Quick Download (Release `v3.4`)

> Recommended: Download individual scripts or the bundled deployment kit directly from **[Release v3.4](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.4)** — no need to clone the full repository.

### All-in-One Package
- **[Eigen_Deploy_Kit_v3.4.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/Eigen_Deploy_Kit_v3.4.zip)** — Contains all production deployment files (`server/` + `vps-client/` + `classroom-client/`).

### Server Files (Deploy to Ubuntu 20.04–26.04 LTS Cloud Server with Gmail IMAP Access)
| File | Description | Direct Download |
| :--- | :--- | :--- |
| `server.py` | Zero-dependency Python 3 relay server (IMAP IDLE + Aliyun IMDSv2 PKCS#7 attestation + auto seat mapping + `/api/classroom/pwd` + `/classroom-admin` 4h email-OTP console) | [Download `server.py`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` background service unit file | [Download `eigen-otp.service`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/eigen-otp.service) |

### RemoteLab VPS Client Files (Deploy to Alibaba Cloud Windows VPS Image)
| File | Description | Direct Download |
| :--- | :--- | :--- |
| `EigenVLabHelper_v3.3.exe` | Windows VPS floating login & OTP assistant (native .NET 4, zero-clipboard auto-fill, no Python required; unchanged from v3.3) | [Download `EigenVLabHelper_v3.3.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/EigenVLabHelper_v3.3.exe) |
| `install_vps.ps1` | Unified silent installer (`-ServerUrl` + `-MasterToken`, plus `-UpgradeInPlace` for existing VPS images) | [Download `install_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/install_vps.ps1) |
| `uninstall_vps.ps1` | One-click VPS client uninstaller | [Download `uninstall_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/uninstall_vps.ps1) |

### Local Classroom VMware Client Files (Deploy to Single Golden VMware Image)
| File | Description | Direct Download |
| :--- | :--- | :--- |
| `EigenClassroomHelper_v3.4.exe` | Minimal password-only floating auto-fill helper for local VMware VMs (25.5 KB native .NET 4, zero clipboard, friendly off-hours prompt) | [Download `EigenClassroomHelper_v3.4.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/EigenClassroomHelper_v3.4.exe) |
| `install_classroom.ps1` | Unified silent installer reusing the exact same AWS `-ServerUrl` + `-MasterToken` (plus `-UpgradeInPlace`) | [Download `install_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/install_classroom.ps1) |
| `uninstall_classroom.ps1` | One-click classroom client uninstaller | [Download `uninstall_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/uninstall_classroom.ps1) |

---

## Quick Deployment Summary

### 1. AWS Ubuntu Server (Shared by RemoteLab & Local Classroom)
```bash
sudo mkdir -p /opt/eigen-otp && sudo chown -R $(whoami):$(whoami) /opt/eigen-otp
# Upload server.py and eigen-otp.service to /opt/eigen-otp/
cd /opt/eigen-otp
python3 server.py --init-config --owner-account-id <YOUR_ALIYUN_UID>
# Edit config.json: fill Gmail address, 16-char App Password, seat passwords,
# classroom_login_password, classroom_require_window: true, and classroom_admin_emails
python3 server.py --test-imap --config /opt/eigen-otp/config.json
sed -i "s/^User=.*/User=$(whoami)/" eigen-otp.service
sudo cp eigen-otp.service /etc/systemd/system/eigen-otp.service
sudo systemctl daemon-reload && sudo systemctl enable --now eigen-otp
```
Expose local port `8085` over HTTPS via Nginx Proxy Manager (with `Cache Assets` **OFF** and `Force SSL` **ON**).

### 2. Local Classroom Golden VMware Image (`classroom-client/`)
Ensure `"classroom_login_password"`, `"classroom_require_window": true`, `"classroom_window_hours": 4`, and `"classroom_admin_emails": ["trainer1@siemens.com"]` are configured in AWS `/opt/eigen-otp/config.json` (then run `sudo systemctl restart eigen-otp`). Copy `EigenClassroomHelper_v3.4.exe` and `install_classroom.ps1` into `C:\Temp` inside your golden VMware VM and run in an elevated PowerShell:
```powershell
cd C:\Temp
# Fresh install / reinstall after uninstall:
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -ServerUrl "https://<YOUR_HTTPS_DOMAIN>" -MasterToken "<VPS_MASTER_TOKEN>"
# Or upgrade an existing installed v3.3 VMware image in-place:
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -UpgradeInPlace
```
Before class, open `https://<YOUR_HTTPS_DOMAIN>/classroom-admin` on a phone or PC, sign in with an allowlisted trainer email OTP, and click **Open 4 Hours**. Delete `C:\Temp` before saving the golden VMware image.

### 3. Alibaba Cloud RemoteLab Windows VPS Image (`vps-client/`)
Copy `EigenVLabHelper_v3.3.exe` and `install_vps.ps1` to `C:\Temp` and run in an elevated PowerShell:
```powershell
cd C:\Temp
# Fresh install / reinstall after uninstall:
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -ServerUrl "https://<YOUR_HTTPS_DOMAIN>" -MasterToken "<VPS_MASTER_TOKEN>"
# Or upgrade an existing installed VPS image in-place:
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -UpgradeInPlace
```
Verify with `Ctrl + Alt + E`, delete `C:\Temp`, then shut down and save the custom Alibaba Cloud image.

---

## Security & Privacy Notice
- This repository contains **zero real credentials, personal emails, domains, IPs, or Alibaba Cloud UIDs**.
- **Never commit or share your production `/opt/eigen-otp/config.json`** — each SITRAIN region should generate its own isolated `config.json` and `vps_master_token` via `--init-config`.

## Repository Structure
- `server.py`, `eigen-otp.service`, `config.example.json`, `test_server.py` — Cloud relay server & unit tests (`python -m unittest test_server.py -v`).
- `vps-client/` — Alibaba Cloud VPS helper C# source (`EigenVLabHelper.cs`), build script (`build.ps1`), prebuilt binary (`EigenVLabHelper_v3.3.exe`), and PowerShell install/uninstall scripts.
- `classroom-client/` — Local VMware classroom minimal password helper C# source (`EigenClassroomHelper.cs`), build script (`build.ps1`), prebuilt binary (`EigenClassroomHelper_v3.4.exe`), and PowerShell install/uninstall scripts.
- `docs/` — Bilingual HTML manual sources (`manual.html`, `manual.en.html`), sanitized HD screenshots (`assets/`), and Playwright PDF generator (`generate_pdf.py`).
