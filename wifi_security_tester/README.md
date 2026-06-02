# WiFi Security Tester - 安装与使用指南

## 免责声明

**本工具仅供测试自己拥有或已获得书面授权的家庭网络使用。未经授权的无线网络入侵在大多数国家属于违法行为。使用本工具即表示您同意承担全部责任。**

---

## 系统要求

- **操作系统**: Linux (Kali Linux / Ubuntu 20.04+ / Parrot OS / WSL2)
- **无线网卡**: 支持监听模式 (monitor mode) 和帧注入
- **Python**: 3.8+
- **权限**: root (sudo)

## 推荐环境

| 环境 | 优点 | 缺点 |
|------|------|------|
| Kali Linux | 内置所有工具，即装即用 | 需要单独系统或虚拟机 |
| WSL2 + 外置 USB 网卡 | Windows 下直接运行 | 需要 USB 直通配置 |
| 虚拟机 + USB 网卡直通 | 隔离性好 | 性能略低 |

---

## 工具安装

### Kali Linux (最简单)

```bash
# 一键安装所有依赖
sudo apt update
sudo apt install aircrack-ng reaver hashcat cowpatty

# 验证安装
airmon-ng
reaver -h
hashcat --version
```

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install aircrack-ng reaver cowpatty

# 安装 hashcat（需要从源码编译或下载二进制）
wget https://hashcat.net/files/hashcat-6.2.6.7z
7z x hashcat-6.2.6.7z
sudo cp hashcat-6.2.6/hashcat /usr/local/bin/
```

### WSL2 (需要额外配置)

```bash
# 在 WSL2 中安装工具（同 Ubuntu）
sudo apt install aircrack-ng reaver

# WSL2 原生不支持监听模式，需要：
# 1. 使用外置 USB 无线网卡并通过 USB 直通到 WSL2
# 2. 或使用 ProxyJump 通过虚拟机中的 Kali
```

---

## 运行工具

```bash
# 赋予执行权限
cd wifi_security_tester
chmod +x main.py

# 交互模式（推荐首次使用）
sudo python3 main.py

# 检查环境
sudo python3 main.py --check

# 直接扫描
sudo python3 main.py --scan

# WPS 安全检测
sudo python3 main.py --wps

# 指定目标进行 WPS 攻击
sudo python3 main.py --wps --bssid AA:BB:CC:DD:EE:FF --essid "MyWiFi"

# 破解已捕获的握手包（纯数字，8位）
sudo python3 main.py --crack capture.cap --numeric -l 8
```

---

## 功能说明

### 1. 网络扫描
- 扫描周围所有 WiFi 网络
- 显示 SSID、BSSID、信道、信号强度、加密方式、WPS 状态
- 帮助识别哪些网络开启了 WPS

### 2. WPS 安全检测
- 使用 `wash` 工具检测路由器 WPS 状态
- 显示 WPS 版本、锁定状态、厂商信息
- 判断网络是否容易受到 Pixie Dust 攻击

### 3. Pixie Dust 攻击
- 利用 WPS 协议的 Pixie Dust 漏洞
- 纯离线攻击，无需暴力尝试
- **大多数现代路由器已修复此漏洞**

### 4. WPS PIN 穷举
- 利用 WPS 协议的 PIN 验证缺陷
- 最多 11,000 次尝试（而不是 10^8）
- **即使 WPS 锁定，此攻击也可能有效**
- 预计时间：几小时到几天

### 5. WPA 握手包攻击
- 捕获 WPA/WPA2 4-way handshake
- 使用 deauth 攻击强制客户端重连
- 需要至少一个活跃客户端连接目标网络

### 6. 纯数字密码破解
- 破解 1-8 位纯数字 WiFi 密码
- 使用 hashcat GPU 加速（推荐）
- 8 位数字（10^8 = 1 亿）需要 GPU 才能在合理时间内完成

---

## 密码破解时间参考

假设使用 NVIDIA RTX 3080 (约 500 MH/s)：

| 密码类型 | 组合数 | 破解时间 |
|---------|--------|---------|
| 6位纯数字 | 1,000,000 | < 1 秒 |
| 8位纯数字 | 100,000,000 | ~3 分钟 |
| 8位字母数字 | 2.18 万亿 | 不可能 |
| 12位混合密码 | 约 10^22 | 不可能 |

---

## 安全建议

测试完成后，请根据结果采取以下措施：

1. **关闭 WPS** - 在路由器设置中禁用 WPS/QSS 功能
2. **使用强密码** - 至少 12 位，包含字母（大小写）、数字、特殊符号
3. **定期更换密码** - 建议每 3-6 个月更换一次
4. **检查路由器固件** - 及时更新到最新版本
5. **关闭 WPS** 后定期检查是否被重新开启
6. **使用 WPA3** - 如果路由器和设备支持，升级到 WPA3

---

## 文件结构

```
wifi_security_tester/
├── main.py              # 主程序入口
├── wifi_tester.py       # 核心模块（扫描、捕获、报告）
├── wps_attack.py        # WPS 攻击模块
├── handshake_crack.py   # 握手包破解模块
├── requirements.txt     # Python 依赖（无）
└── README.md            # 本文档
```

---

## 常见问题

**Q: Windows 下能运行吗？**
A: 不能。Windows 不支持原始套接字和监听模式。需要使用 Kali Linux 或 WSL2。

**Q: 无线网卡不进入监听模式怎么办？**
A: 确认网卡支持监听模式。外置 USB 网卡推荐：Alfa AWUS036ACH、TP-Link TL-WN722N。

**Q: Pixie Dust 攻击失败？**
A: 大多数 2015 年后的路由器已修复此漏洞。请尝试 WPS PIN 穷举。

**Q: 握手包捕获失败？**
A: 确保有客户端设备连接到目标 WiFi，且距离足够近。

**Q: hashcat 报错 "no NVidia platform found"？**
A: 需要安装 NVIDIA 驱动和 CUDA toolkit，或使用 CPU 模式（较慢）。
