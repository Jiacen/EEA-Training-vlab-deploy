# SIEMENS SITRAIN — Eigen 教学环境统一部署与免注册登录方案 (v3.3)

[English](./README.md) | **简体中文**

面向 SITRAIN **本地教室 PC / VMware 虚拟机**与**远程云端实验室（RemoteLab）**的标准化教学环境部署套件，实现单 Gmail 多别名统一管理、学员免个人邮箱注册直接上课，以及**零剪贴板自动填密（绝不暴露明文密码）**。

- **`v3.3` 核心升级**：
  - **零剪贴板防明文直填**：全面移除「复制密码」按钮，改用 Windows UI Automation 精准锁死 `EigenEngineeringAgent.exe` 的 `IsPassword == true` 掩码框，原子直填并瞬间自动回车提交，**永不进剪贴板、绝不能粘到记事本看明文**。
  - **新增本地教室 VMware 极简密码助手（`classroom-client/`）**：各区域仅需维护 1 份通用 VMware 母盘，复用同一台 AWS 服务器与同一个 `MasterToken`，云端统一托管密码并实现零剪贴板自动填密。
- **完整部署与运维手册（PDF 双语版）**：
  - **简体中文**：[Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf)（7 章完整架构、高清界面图、双端部署 SOP 与排错指南）
  - **English**：[Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.3_EN.pdf](./Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.3_EN.pdf)（面向全球 SITRAIN 同事的完整英文版）
- **Release `v3.3` 发布页（推荐直接从此下载脚本）**：[GitHub Releases v3.3](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.3)

---

## 核心交付文件直链下载（Release `v3.3`）

> 推荐直接点击下方直链下载部署脚本或整包压缩包，无需克隆整个代码仓库。

- **一键下载完整部署包（含服务端 + 阿里云客户端 + 本地教室客户端）**：[Eigen_Deploy_Kit_v3.3.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/Eigen_Deploy_Kit_v3.3.zip)

### 1. 服务端（部署至可正常接收 Gmail 邮件的 Ubuntu 云服务器，如 AWS，双场景共用）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `server.py` | 零依赖 Python 3 中转服务端（IMAP IDLE 实时监听 + 阿里云 PKCS#7 硬件验签 + Demo/Image 自动映射 + `/api/classroom/pwd` 教室云端取密） | [直接下载 `server.py`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` 后台常驻与开机自启配置 | [直接下载 `eigen-otp.service`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/eigen-otp.service) |

### 2. 阿里云 RemoteLab 客户端（部署至阿里云 Windows VPS 实验镜像）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `EigenVLabHelper_v3.3.exe` | 阿里云 VPS 隐藏自动弹窗登录助手（原生 .NET 4，零剪贴板自动填密 + 2～10 秒实时弹码，免装 Python） | [直接下载 `EigenVLabHelper_v3.3.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/EigenVLabHelper_v3.3.exe) |
| `install_vps.ps1` | 阿里云 VPS 统一隐藏安装脚本（支持 `-ServerUrl` + `-MasterToken` 全新安装及 `-UpgradeInPlace` 原地升级） | [直接下载 `install_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/install_vps.ps1) |
| `uninstall_vps.ps1` | VPS 客户端一键卸载脚本 | [直接下载 `uninstall_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/uninstall_vps.ps1) |

### 3. 本地教室 VMware 客户端（部署至唯一 1 份 VMware 教学母盘内部）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `EigenClassroomHelper_v3.3.exe` | 本地 VMware 极简密码助手（25 KB 原生 .NET 4，不显示邮箱/验证码，仅做零剪贴板自动填密） | [直接下载 `EigenClassroomHelper_v3.3.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/EigenClassroomHelper_v3.3.exe) |
| `install_classroom.ps1` | VMware 母盘统一隐藏安装脚本（直接复用 AWS 同一个 `-ServerUrl` 与 `-MasterToken`，支持 `-UpgradeInPlace`） | [直接下载 `install_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/install_classroom.ps1) |
| `uninstall_classroom.ps1` | 教室版客户端一键卸载脚本 | [直接下载 `uninstall_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.3/uninstall_classroom.ps1) |

---

## 安装命令速查（管理员 PowerShell）

### 阿里云 VPS（`vps-client/`）
```powershell
cd C:\Temp
# 1. 全新安装 / 卸载后重装：
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -ServerUrl "https://<你的HTTPS域名>" -MasterToken "<你的vps_master_token>"
# 2. 如已安装过一次且未卸载，后续更新了新版 exe 后可直接原地升级（自动沿用原配置）：
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -UpgradeInPlace
# 3. 彻底卸载：
powershell -ExecutionPolicy Bypass -File .\uninstall_vps.ps1
```

### 本地教室 VMware 虚拟机（`classroom-client/`）
先在 AWS 的 `/opt/eigen-otp/config.json` 中增加 `"classroom_login_password": "你的教室统一Eigen密码"` 并执行 `sudo systemctl restart eigen-otp`，再在虚拟机内运行：
```powershell
cd C:\Temp
# 1. 全新安装 / 卸载后重装（与阿里云共用同一域名与 MasterToken）：
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -ServerUrl "https://<你的HTTPS域名>" -MasterToken "<你的vps_master_token>"
# 2. 如已安装过一次且未卸载，后续更新了新版 exe 后可直接原地升级（自动沿用原配置）：
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -UpgradeInPlace
# 3. 彻底卸载：
powershell -ExecutionPolicy Bypass -File .\uninstall_classroom.ps1
```
> 两种安装完成后均请验证 `Ctrl + Alt + E` 呼出正常并**彻底删除 `C:\Temp` 临时目录**，再关机封存镜像。

---

## 安全提醒
- 本仓库已全面脱敏，不含任何真实邮箱、密码、域名、公网 IP 或阿里云 UID。
- **严禁提交或外发生产环境的 `/opt/eigen-otp/config.json`**；其他区域 SITRAIN 团队独立部署时，请按手册运行 `python3 server.py --init-config` 生成各自独立的配置与密钥。
