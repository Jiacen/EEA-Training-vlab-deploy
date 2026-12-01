# SIEMENS SITRAIN — Eigen Unified Teaching Environment Deployment Kit (v3.2)

**English** | [简体中文](./README.zh-CN.md)

Standardized deployment and registration-free login solution for **Siemens Eigen Engineering Agent (TIA Portal)** across both **SITRAIN local classroom PCs / VMs** and **Alibaba Cloud RemoteLab** environments.

- **Key Value**: Students directly use pre-bound Eigen teaching accounts without registering personal Siemens IDs, managed centrally through a single Gmail account with plus-addressing aliases (`+01`–`+26` for classrooms, `+vlab01`–`+vlab04` for RemoteLab).
- **Complete Deployment & Operations Manual (PDF)**: [Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf) *(13 pages, fully desensitized, with 15 annotated real screenshots and troubleshooting guide)*.
- **Direct Release Downloads (`v3.2`)**: [GitHub Releases v3.2](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.2)

---

## Architecture Overview

1. **Scenario A — Local Classroom PCs / VMs**
   - Single regional master Gmail (`your-lab@gmail.com`) + aliases (`+01`..`+26`).
   - Gmail filters route Siemens ID 2FA verification codes by classroom range directly to each regional trainer's corporate email — no VPN or master Gmail login needed for trainers.
2. **Scenario B — Remote Cloud Lab (Alibaba Cloud ECS + Siemens RemoteLab)**
   - **AWS Ubuntu Server (`server.py` v3)**: Zero-dependency Python 3 service using Gmail IMAP IDLE, OpenSSL verification of Alibaba Cloud IMDSv2 PKCS#7 hardware identity documents, owner UID allowlisting, and cloud-hosted credential delivery.
   - **Windows VPS Helper (`EigenVLabHelper_v3.2.exe`)**: Lightweight native .NET 4 stealth tray/floating assistant (zero local passwords on disk). Automatically identifies the active seat via RemoteLab `GetUserInfo` (`pO_DNAME`) or signed Alibaba Cloud `image-id`, provides one-click email/password copy, and displays the 6-digit OTP within 2–10 seconds.

---

## Quick Download (Release `v3.2`)

> Recommended: Download individual scripts or the bundled deployment kit directly from **[Release v3.2](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.2)** — no need to clone the full repository.

### All-in-One Package
- **[Eigen_Deploy_Kit_v3.2.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/Eigen_Deploy_Kit_v3.2.zip)** — Contains only the 5 production deployment files (`server/` + `client/`).

### Server Files (Deploy to Overseas AWS Ubuntu)
| File | Description | Direct Download |
| :--- | :--- | :--- |
| `server.py` | Zero-dependency Python 3 OTP relay server (IMAP IDLE + Aliyun IMDSv2 PKCS#7 attestation + auto seat mapping) | [Download `server.py`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` background service unit file | [Download `eigen-otp.service`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/eigen-otp.service) |

### Client Files (Deploy to Alibaba Cloud Windows VPS Image)
| File | Description | Direct Download |
| :--- | :--- | :--- |
| `EigenVLabHelper_v3.2.exe` | Windows VPS floating login & OTP assistant (native .NET 4, no Python required) | [Download `EigenVLabHelper_v3.2.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/EigenVLabHelper_v3.2.exe) |
| `install_vps.ps1` | Unified silent installer (identical command across all seat images using `-ServerUrl` + `-MasterToken`) | [Download `install_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/install_vps.ps1) |
| `uninstall_vps.ps1` | One-click client uninstaller | [Download `uninstall_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/uninstall_vps.ps1) |

---

## Quick Deployment Summary

### 1. Local Classroom Only
Configure a single master Gmail with plus-addressing aliases and per-classroom forwarding filters (see **Chapter 2** of the PDF manual).

### 2. Remote Cloud Lab (AWS Ubuntu Server)
```bash
sudo mkdir -p /opt/eigen-otp && sudo chown -R $(whoami):$(whoami) /opt/eigen-otp
# Upload server.py and eigen-otp.service to /opt/eigen-otp/
cd /opt/eigen-otp
python3 server.py --init-config --owner-account-id <YOUR_ALIYUN_UID>
# Edit config.json with Gmail address, 16-char App Password, and seat passwords
python3 server.py --test-imap --config /opt/eigen-otp/config.json
sed -i "s/^User=.*/User=$(whoami)/" eigen-otp.service
sudo cp eigen-otp.service /etc/systemd/system/eigen-otp.service
sudo systemctl daemon-reload && sudo systemctl enable --now eigen-otp
```
Expose local port `8085` over HTTPS via Nginx Proxy Manager (with `Cache Assets` **OFF** and `Force SSL` **ON**).

### 3. Remote Cloud Lab (Alibaba Cloud Windows VPS Image)
After completing one initial Eigen login + Log Off on the golden image, copy `EigenVLabHelper_v3.2.exe` and `install_vps.ps1` to `C:\Temp` and run in an elevated PowerShell:
```powershell
cd C:\Temp
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -ServerUrl "https://<YOUR_HTTPS_DOMAIN>" -MasterToken "<VPS_MASTER_TOKEN>"
```
Delete `C:\Temp` after verifying, then shut down and save the custom Alibaba Cloud image.

---

## Security & Privacy Notice
- This repository contains **zero real credentials, personal emails, domains, IPs, or Alibaba Cloud UIDs**.
- **Never commit or share your production `/opt/eigen-otp/config.json`** — each SITRAIN region should generate its own isolated `config.json` and `vps_master_token` via `--init-config`.

## Repository Structure
- `server.py`, `eigen-otp.service`, `config.example.json`, `test_server.py` — Cloud relay server & unit tests (`python -m unittest test_server.py -v`).
- `vps-client/` — Windows helper C# source (`EigenVLabHelper.cs`), build script (`build.ps1`), prebuilt binary (`EigenVLabHelper_v3.2.exe`), and PowerShell install/uninstall scripts.
- `docs/` — HTML source (`manual.html`), redacted screenshots (`assets/`), and Playwright PDF generator (`generate_pdf.py`).
