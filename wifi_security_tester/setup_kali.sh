#!/bin/bash
# =============================================================================
# WiFi Security Tester v2.0 - Kali Linux 环境安装脚本
# =============================================================================
# 用法:
#   chmod +x setup.sh
#   sudo ./setup.sh
#
# 运行前请确保:
#   1. 已连接互联网
#   2. 有 sudo 权限
#   3. 运行在 Kali Linux 系统上
# =============================================================================

set -e

echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║      WiFi Security Tester v2.0 - 环境安装脚本                    ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

# ── 检查是否为 root ──────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo "[!] 请使用 root 权限运行: sudo ./setup.sh"
    exit 1
fi

# ── 检测 GPU 类型 ────────────────────────────────────────────────────────────
echo "[*] 检测 GPU 类型..."
GPU_TYPE=""
if lspci | grep -i "nvidia" > /dev/null 2>&1; then
    GPU_TYPE="nvidia"
    GPU_NAME=$(lspci | grep -i nvidia | head -1 | sed 's/.*: //')
    echo "[+] 检测到 NVIDIA GPU: $GPU_NAME"
elif lspci | grep -i "amd\|radeon" > /dev/null 2>&1; then
    GPU_TYPE="amd"
    echo "[+] 检测到 AMD GPU"
elif lspci | grep -i "intel" > /dev/null 2>&1; then
    GPU_TYPE="intel"
    echo "[+] 检测到 Intel GPU (仅支持 CPU 破解)"
else
    GPU_TYPE="unknown"
    echo "[!] 未检测到支持的 GPU，将使用纯 CPU 破解"
fi
echo ""

# ── 1. 更新 apt ──────────────────────────────────────────────────────────────
echo "[*] 更新 apt 包列表..."
apt update -qq
echo "[+] apt 更新完成"
echo ""

# ── 2. 安装核心安全工具 ───────────────────────────────────────────────────────
echo "[*] 安装核心安全工具..."
CORE_TOOLS=(
    aircrack-ng          # 网络扫描、握手包捕获
    reaver               # WPS 攻击
    hashcat              # GPU/CPU 密码破解
    hashcat-utils        # hashcat 工具集
    wireguard-tools      # 依赖
    cowpatty             # 握手包验证
    tshark               # 网络包解析
    python3              # Python 3
    python3-pip          # pip
    python3-venv         # 虚拟环境
    ncurses-bin          # clear 命令
)

echo "[*] 安装: ${CORE_TOOLS[*]}"
apt install -y "${CORE_TOOLS[@]}" 2>&1 | grep -v "^Selecting\|^Preparing\|^Unpacking\|^Setting\|^Processing"
echo "[+] 核心工具安装完成"
echo ""

# ── 3. 安装 hcxtools (PMKID 攻击必需) ────────────────────────────────────────
echo "[*] 安装 hcxtools (PMKID 提取工具)..."
if ! command -v hcxpcaptool &> /dev/null; then
    apt install -y hcxtools 2>&1 | grep -v "^Selecting\|^Preparing\|^Unpacking\|^Setting\|^Processing"
    echo "[+] hcxtools 安装完成"
else
    echo "[+] hcxtools 已安装"
fi
echo ""

# ── 4. 安装 hcxdumptool (直接捕获 PMKID) ──────────────────────────────────────
echo "[*] 安装 hcxdumptool (PMKID 直接捕获)..."
if ! command -v hcxdumptool &> /dev/null; then
    apt install -y hcxdumptool 2>&1 | grep -v "^Selecting\|^Preparing\|^Unpacking\|^Setting\|^Processing"
    echo "[+] hcxdumptool 安装完成"
else
    echo "[+] hcxdumptool 已安装"
fi
echo ""

# ── 5. NVIDIA GPU 配置 ────────────────────────────────────────────────────────
if [ "$GPU_TYPE" = "nvidia" ]; then
    echo "[*] 配置 NVIDIA GPU 加速..."

    # 检测是否已安装驱动
    if command -v nvidia-smi &> /dev/null; then
        echo "[+] NVIDIA 驱动已安装"
        nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv
    else
        echo "[*] 安装 NVIDIA 驱动..."
        apt install -y nvidia-driver firmware-linux-nonfree 2>&1 | tail -5
    fi

    # 安装 CUDA Toolkit
    if ! command -v nvcc &> /dev/null; then
        echo "[*] 安装 CUDA Toolkit..."
        # Kali 自带仓库中的 CUDA 相关包
        apt install -y ocl-icd-libopencl1 nvidia-cuda-toolkit 2>&1 | tail -5
    else
        echo "[+] CUDA Toolkit 已安装"
    fi

    # 验证 hashcat GPU 支持
    echo ""
    echo "[*] 验证 hashcat GPU 支持..."
    hashcat --backend-info 2>&1 | grep -i "cuda\|opencl\|gpu" || echo "[*] hashcat 信息获取中..."

    echo ""
    echo "[+] hashcat GPU 测试..."
    hashcat -m 2500 -b 2>&1 | tail -10 || echo "[!] GPU 测试失败，将回退到 CPU 模式"

elif [ "$GPU_TYPE" = "amd" ]; then
    echo "[*] 配置 AMD GPU 加速..."
    apt install -y rocm-runtime rocm-opencl-runtime opencl-icd 2>&1 | tail -3
    echo "[+] AMD GPU 配置完成"

elif [ "$GPU_TYPE" = "unknown" ]; then
    echo "[!] 无 GPU 或 GPU 未识别，将使用 CPU 模式"
fi
echo ""

# ── 6. 安装 Python 依赖 ──────────────────────────────────────────────────────
echo "[*] 安装 Python 依赖..."
pip3 install --upgrade pip setuptools wheel 2>&1 | tail -3

# 尝试安装可选依赖（失败不影响主程序）
echo "[*] 安装可选 Python 包..."
pip3 install pyshark 2>&1 | tail -3 || echo "[*] pyshark 安装失败（可选，不影响）"
echo ""

# ── 7. 安装 hcxdumptool 工具集 ───────────────────────────────────────────────
echo "[*] 安装额外工具..."

# wlandump / wlanhcx2ssid 等辅助工具
if [ -f /usr/bin/hcxpcaptool ]; then
    echo "[+] hcxtools 工具链可用"
fi

# ── 8. 验证安装 ───────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║                    安装验证                                      ║"
echo "╚══════════════════════════════════════════════════════════════════╝"

TOOLS=(
    "airmon-ng:监听模式"
    "airodump-ng:网络扫描"
    "aireplay-ng:Deauth攻击"
    "reaver:WPS攻击"
    "wash:WPS扫描"
    "hashcat:密码破解"
    "hcxpcaptool:PMKID提取"
    "hcxdumptool:PMKID捕获"
    "cowpatty:握手验证"
    "tshark:包解析"
)

ALL_OK=true
for item in "${TOOLS[@]}"; do
    IFS=':' read -r cmd desc <<< "$item"
    if command -v "$cmd" &> /dev/null; then
        version=$($cmd --version 2>/dev/null | head -1 || $cmd 2>&1 | head -1 || echo "")
        echo "[${GREEN}✓${NC}] $cmd - $desc: $version"
    else
        echo "[${RED}✗${NC}] $cmd - $desc: 未安装"
        ALL_OK=false
    fi
done

# Python 验证
echo ""
if command -v python3 &> /dev/null; then
    py_version=$(python3 --version)
    echo "[${GREEN}✓${NC}] python3: $py_version"
else
    echo "[${RED}✗${NC}] python3: 未安装"
    ALL_OK=false
fi

# GPU 验证
echo ""
if command -v nvidia-smi &> /dev/null; then
    echo "[${GREEN}✓${NC}] NVIDIA GPU: $(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null || echo '检测到')"
elif [ "$GPU_TYPE" = "amd" ]; then
    echo "[${GREEN}✓${NC}] AMD GPU: 已配置"
else
    echo "[${YELLOW}~${NC}] GPU: 未配置（将使用 CPU 破解）"
fi

# hashcat GPU 验证
echo ""
echo "[*] hashcat GPU 加速测试..."
if hashcat -I 2>/dev/null | grep -qi "cuda\|opencl\|device"; then
    echo "[${GREEN}✓${NC}] hashcat GPU: 可用"
    hashcat -I 2>/dev/null
else
    echo "[${YELLOW}~${NC}] hashcat GPU: 不可用（将使用 CPU 模式）"
fi

# ── 9. 复制工具到系统路径 ────────────────────────────────────────────────────
TOOL_DIR="/opt/wifi-security-tester"
echo ""
read -p "[?] 是否将工具复制到 $TOOL_DIR ? (y/n): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    if [ -d "$(dirname "$TOOL_DIR")" ]; then
        cp -r . "$TOOL_DIR" 2>/dev/null || true
        echo "[+] 工具已复制到: $TOOL_DIR"
        echo "[*] 运行方式: cd $TOOL_DIR && sudo python3 main.py"
    fi
fi

# ── 完成 ──────────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║                    安装完成！                                  ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""
echo "下一步操作:"
echo "  1. 重启系统:     sudo reboot"
echo "  2. 运行工具:     sudo python3 main.py --check"
echo "  3. 性能测试:     sudo python3 main.py --bench"
echo "  4. 网络扫描:     sudo python3 main.py --scan"
echo ""
if [ "$GPU_TYPE" = "nvidia" ]; then
    echo "GPU 加速已配置，hashcat 将使用 NVIDIA GPU 破解"
elif [ "$GPU_TYPE" = "unknown" ]; then
    echo "未检测到 GPU，将使用 CPU 多进程破解"
fi
echo ""
