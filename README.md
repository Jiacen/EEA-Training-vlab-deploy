# SIEMENS SITRAIN — Eigen 教学环境统一部署与免注册登录方案 (v3.2)

面向 SITRAIN **本地教室 PC 机**与**远程云端实验室（RemoteLab）**的标准化教学环境部署套件，实现单 Gmail 多别名统一管理、学员免个人邮箱注册直接上课。

- **完整部署与运维手册（PDF）**：[Eigen远程实验室验证码系统_完整部署与运维手册.pdf](./Eigen远程实验室验证码系统_完整部署与运维手册.pdf)（含双场景架构、15 张全实拍脱敏标注图、各区域独立搭建与排错指南）
- **一键打包下载全部文件**：[EEA-Training-vlab-deploy-main.zip](https://github.com/Jiacen/EEA-Training-vlab-deploy/archive/refs/heads/main.zip)

---

## 核心交付文件快捷下载

### 服务端（部署至海外 AWS Ubuntu）
| 文件 | 作用说明 | 快捷获取 |
| :--- | :--- | :--- |
| `server.py` | 零依赖 Python 3 中转服务端（v3：IMAP IDLE 实时监听 + 阿里云 PKCS#7 硬件验签 + Demo/Image 自动映射） | [查看 / 下载](./server.py) · [Raw 直链](https://github.com/Jiacen/EEA-Training-vlab-deploy/raw/main/server.py) |
| `eigen-otp.service` | Ubuntu `systemd` 后台常驻与开机自启配置 | [查看 / 下载](./eigen-otp.service) · [Raw 直链](https://github.com/Jiacen/EEA-Training-vlab-deploy/raw/main/eigen-otp.service) |
| `config.example.json` | 服务端脱敏配置模板（严禁上传真实 `config.json`） | [查看模板](./config.example.json) |
| `test_server.py` | 服务端单元测试（`python -m unittest test_server.py -v`） | [查看源码](./test_server.py) |

### 客户端（部署至阿里云 Windows VPS 实验镜像）
| 文件 | 作用说明 | 快捷获取 |
| :--- | :--- | :--- |
| `vps-client/EigenVLabHelper_v3.2.exe` | 阿里云 Windows VPS 隐藏自动弹窗登录助手（原生 .NET 4，免装 Python） | [直接下载 (.exe)](https://github.com/Jiacen/EEA-Training-vlab-deploy/raw/main/vps-client/EigenVLabHelper_v3.2.exe) |
| `vps-client/install_vps.ps1` | 阿里云 VPS 统一隐藏安装脚本（`-ServerUrl` + `-MasterToken` 全站共用一条命令） | [查看 / 下载](./vps-client/install_vps.ps1) · [Raw 直链](https://github.com/Jiacen/EEA-Training-vlab-deploy/raw/main/vps-client/install_vps.ps1) |
| `vps-client/uninstall_vps.ps1` | VPS 客户端一键卸载脚本 | [查看 / 下载](./vps-client/uninstall_vps.ps1) · [Raw 直链](https://github.com/Jiacen/EEA-Training-vlab-deploy/raw/main/vps-client/uninstall_vps.ps1) |
| `vps-client/EigenVLabHelper.cs` & `build.ps1` | 客户端完整源码与 Windows 原生编译脚本 | [查看源码](./vps-client/EigenVLabHelper.cs) |

### 文档源码
| 文件 / 目录 | 说明 |
| :--- | :--- |
| `docs/manual.html` & `docs/generate_pdf.py` | PDF 手册 HTML 源码与 Playwright 渲染脚本（修改后运行 `python docs/generate_pdf.py` 即可重建 PDF） |
| `docs/assets/` | 已脱敏并标注的 15 张实拍配图 |
