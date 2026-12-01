# SIEMENS SITRAIN — Eigen 教学环境统一部署与免注册登录方案 (v3.2)

[English](./README.md) | **简体中文**

面向 SITRAIN **本地教室 PC 机**与**远程云端实验室（RemoteLab）**的标准化教学环境部署套件，实现单 Gmail 多别名统一管理、学员免个人邮箱注册直接上课。

- **完整部署与运维手册（PDF）**：[Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf)（含双场景架构、15 张全实拍脱敏标注图、各区域独立搭建与排错指南）
- **Release `v3.2` 发布页（推荐直接从此下载脚本）**：[GitHub Releases v3.2](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/tag/v3.2)

---

## 核心交付文件直链下载（Release `v3.2`）

> 推荐直接点击下方直链下载部署脚本或整包压缩包，无需克隆整个代码仓库。

- **一键下载完整部署包（仅含 5 个生产文件）**：[Eigen_Deploy_Kit_v3.2.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/Eigen_Deploy_Kit_v3.2.zip)

### 服务端（部署至海外 AWS Ubuntu）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `server.py` | 零依赖 Python 3 中转服务端（v3：IMAP IDLE 实时监听 + 阿里云 PKCS#7 硬件验签 + Demo/Image 自动映射） | [直接下载 `server.py`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` 后台常驻与开机自启配置 | [直接下载 `eigen-otp.service`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/eigen-otp.service) |

### 客户端（部署至阿里云 Windows VPS 实验镜像）
| 文件 | 作用说明 | 直接下载 |
| :--- | :--- | :--- |
| `EigenVLabHelper_v3.2.exe` | 阿里云 Windows VPS 隐藏自动弹窗登录助手（原生 .NET 4，免装 Python） | [直接下载 `EigenVLabHelper_v3.2.exe`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/EigenVLabHelper_v3.2.exe) |
| `install_vps.ps1` | 阿里云 VPS 统一隐藏安装脚本（`-ServerUrl` + `-MasterToken` 全站共用一条命令） | [直接下载 `install_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/install_vps.ps1) |
| `uninstall_vps.ps1` | VPS 客户端一键卸载脚本 | [直接下载 `uninstall_vps.ps1`](https://github.com/Jiacen/EEA-Training-vlab-deploy/releases/download/v3.2/uninstall_vps.ps1) |

---

## 安全提醒
- 本仓库已全面脱敏，不含任何真实邮箱、密码、域名、公网 IP 或阿里云 UID。
- **严禁提交或外发生产环境的 `/opt/eigen-otp/config.json`**；其他区域 SITRAIN 团队独立部署时，请按手册运行 `python3 server.py --init-config` 生成各自独立的配置与密钥。
