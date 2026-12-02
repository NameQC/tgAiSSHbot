
# ==========================================
# 1. 安装基础环境
# ==========================================

# Ubuntu/Debian 执行：
apt update && apt install -y git python3 python3-pip

# CentOS/RHEL 执行：
# yum install -y git python3 python3-pip


# ==========================================
# 2. 下载代码到服务器
# ==========================================
git clone https://github.com/NameQC/tgAiSSHbot.git /opt/tgsshbot


# ==========================================
# 3. 配置 Token 文件
# ==========================================
mv /opt/tgsshbot/.env.example /opt/tgsshbot/.env
nano /opt/tgsshbot/.env
# （在 nano 里填好 Token 和 ID，按 Ctrl+O 保存，回车，Ctrl+X 退出）


# ==========================================
# 4. 装依赖并后台运行
# ==========================================
# 装依赖（必须加这两个参数，否则新版系统会报错）
pip3 install -r /opt/tgsshbot/requirements.txt --break-system-packages --ignore-installed cryptography

-----------------
# 启动机器人
-----------------
nohup python3 /opt/tgsshbot/bot.py > /opt/tgsshbot/bot.log 2>&1 &

-----------------
# 关闭机器人
-----------------
pkill -f "python3 /opt/tgsshbot/bot.py"

-----------------
# 关闭机器人
-----------------
pkill -f "python3 /opt/tgsshbot/bot.py" || true
nohup python3 /opt/tgsshbot/bot.py > /opt/tgsshbot/bot.log 2>&1 &
