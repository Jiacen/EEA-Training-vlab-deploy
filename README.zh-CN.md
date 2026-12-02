# SIEMENS SITRAIN — Eigen 教学环境统一部署与免注册登录方案 (v3.4)

[English](./README.md) | **简体中文**

面向 SITRAIN **本地教室 PC / VMware 虚拟机**与**远程云端实验室（RemoteLab）**的标准化教学环境部署套件，实现单 Gmail 多别名统一管理、学员免个人邮箱注册直接上课、**零剪贴板自动填密**，以及**本地教室 4 小时定时授权防外拷**。

- **`v3.4` 核心升级**：
  - **本地教室 4 小时定时授权防外拷（`/classroom-admin` 控制台）**：本地教室取密接口默认处于**锁定关闭状态**，即使虚拟机被拷贝带离教室，课外时段也无法获取密码。上课前讲师用手机或电脑访问 `https://<你的HTTPS域名>/classroom-admin`，通过**白名单邮箱 6 位一次性验证码**（复用主 Gmail SMTP 发信，免记密码，非白名单静默零发信）登录并一键开启 **4 小时窗口**；4 小时内全教室虚拟机重启/重登均正常填密，再次点击重新计满 4 小时，到期自动关闭或随时手动锁定，并保留完整审计日志。
  - **零剪贴板防明文直填**：双端均采用 Windows UI Automation 精准锁死 `EigenEngineeringAgent.exe` 的 `IsPassword == true` 掩码框，原子直填并瞬间自动回车提交，**永不进剪贴板、绝不能粘到记事本看明文**。
  - **教室端友好提示升级（`EigenClassroomHelper_v3.4.exe`）**：未开启授权时点击「自动填密」，卡片底部直接琥珀色提示 `当前未在授课授权时段，请联系讲师开启`（旧版 `v3.3` 客户端亦可直接受云端开关控制，无需强制重装）。
- **完整部署与运维手册（PDF 双语版 v3.4）**：
  - **简体中文**：[Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf)（7 章完整架构、高清脱敏界面图、4 小时授权 SOP、双端部署与排错指南）
  - **English**：[Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.4_EN.pdf](./Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.4_EN.pdf)（面向全球 SITRAIN 同事的完整英文版）
- **Release `v3.4` 发布页（推荐直接从此下载脚本）**：[GitHub Releases v3.4](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.4)

---

## 核心交付文件直链下载（Release `v3.4`）

> 推荐直接点击下方直链下载部署脚本或整包压缩包，无需克隆整个代码仓库。

- **一键下载完整部署包（含服务端 + 阿里云客户端 + 本地教室客户端）**：[Eigen_Deploy_Kit_v3.4.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/Eigen_Deploy_Kit_v3.4.zip)

### 1. 服务端（部署至可正常接收 Gmail 邮件的 Ubuntu 20.04–26.04 LTS 云服务器，如 AWS，双场景共用）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `server.py` | 零依赖 Python 3 中转服务端（IMAP IDLE 实时监听 + 阿里云 PKCS#7 硬件验签 + Demo/Image 自动映射 + `/api/classroom/pwd` 教室云端取密 + `/classroom-admin` 4 小时白名单邮箱授权台） | [直接下载 `server.py`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` 后台常驻与开机自启配置 | [直接下载 `eigen-otp.service`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/eigen-otp.service) |

### 2. 阿里云 RemoteLab 客户端（部署至阿里云 Windows VPS 实验镜像）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `EigenVLabHelper_v3.3.exe` | 阿里云 VPS 隐藏自动弹窗登录助手（原生 .NET 4，零剪贴板自动填密 + 2～10 秒实时弹码，免装 Python；与 v3.3 相同无需更换） | [直接下载 `EigenVLabHelper_v3.3.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/EigenVLabHelper_v3.3.exe) |
| `install_vps.ps1` | 阿里云 VPS 统一隐藏安装脚本（支持 `-ServerUrl` + `-MasterToken` 全新安装及 `-UpgradeInPlace` 原地升级） | [直接下载 `install_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/install_vps.ps1) |
| `uninstall_vps.ps1` | VPS 客户端一键卸载脚本 | [直接下载 `uninstall_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/uninstall_vps.ps1) |

### 3. 本地教室 VMware 客户端（部署至唯一 1 份 VMware 教学母盘内部）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `EigenClassroomHelper_v3.4.exe` | 本地 VMware 极简密码助手（25.5 KB 原生 .NET 4，零剪贴板自动填密 + 课外未授权友好中文提示） | [直接下载 `EigenClassroomHelper_v3.4.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/EigenClassroomHelper_v3.4.exe) |
| `install_classroom.ps1` | VMware 母盘统一隐藏安装脚本（直接复用 AWS 同一个 `-ServerUrl` 与 `-MasterToken`，支持 `-UpgradeInPlace`） | [直接下载 `install_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/install_classroom.ps1) |
| `uninstall_classroom.ps1` | 教室版客户端一键卸载脚本 | [直接下载 `uninstall_classroom.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.4/uninstall_classroom.ps1) |

---

## 安装与日常授权速查

### 1. 本地教室 VMware 虚拟机（`classroom-client/`）
先在 AWS 的 `/opt/eigen-otp/config.json` 中配置以下 5 项并执行 `sudo systemctl restart eigen-otp`：
```json
"classroom_login_password": "你的教室统一Eigen密码",
"classroom_require_window": true,
"classroom_window_hours": 4,
"classroom_admin_emails": ["trainer1@siemens.com", "trainer2@siemens.com"],
"classroom_admin_token": ""
```
然后在 VMware 母盘中以**管理员 PowerShell** 运行：
```powershell
cd C:\Temp
# 1. 全新安装 / 卸载后重装（与阿里云共用同一域名与 MasterToken）：
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -ServerUrl "https://<你的HTTPS域名>" -MasterToken "<你的vps_master_token>"
# 2. 如已安装过一次且未卸载，后续更新了新版 exe 后可直接原地升级（自动沿用原配置）：
powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -UpgradeInPlace
# 3. 彻底卸载：
powershell -ExecutionPolicy Bypass -File .\uninstall_classroom.ps1
```
- **上课前讲师授权**：手机或电脑打开 `https://<你的HTTPS域名>/classroom-admin` → 输入白名单邮箱收到 6 位一次性验证码登录 → 点 **「一键开启 / 重新计时 4 小时」**（4 小时内全教室重启/重登持续有效，到期自动锁定，也可随时提前手动关闭）。

### 2. 阿里云 VPS（`vps-client/`）
```powershell
cd C:\Temp
# 1. 全新安装 / 卸载后重装：
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -ServerUrl "https://<你的HTTPS域名>" -MasterToken "<你的vps_master_token>"
# 2. 如已安装过一次且未卸载，后续更新了新版 exe 后可直接原地升级（自动沿用原配置）：
powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -UpgradeInPlace
# 3. 彻底卸载：
powershell -ExecutionPolicy Bypass -File .\uninstall_vps.ps1
```
> 两种安装完成后均请验证 `Ctrl + Alt + E` 呼出正常并**彻底删除 `C:\Temp` 临时目录**，再关机封存镜像。

---

## 安全提醒
- 本仓库已全面脱敏，不含任何真实邮箱、密码、域名、公网 IP 或阿里云 UID。
- **严禁提交或外发生产环境的 `/opt/eigen-otp/config.json`**；其他区域 SITRAIN 团队独立部署时，请按手册运行 `python3 server.py --init-config` 生成各自独立的配置与密钥。
