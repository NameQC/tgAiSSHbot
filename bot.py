#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Telegram SSH 运维机器人

运行前提：Python 3.9+，python-telegram-bot 20.x/21.x，asyncssh 2.x
安全前提：必须配置 TG_ALLOWED_IDS 白名单，否则程序拒绝启动。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import time
from io import BytesIO

import asyncssh
from telegram import Bot, BotCommand, KeyboardButton, ReplyKeyboardMarkup, Update
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

# ============================ .env 加载 ============================
def load_env_file(path: str) -> None:
    """手动运行时也读取 .env；systemd 的 EnvironmentFile 优先级更高。"""
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key:
                    os.environ.setdefault(key, value)
    except FileNotFoundError:
        pass


ENV_FILE = os.getenv("BOT_ENV_FILE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".env"
)
load_env_file(ENV_FILE)

# ============================ 配置区 ============================
BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
ALLOWED_IDS = {
    int(x.strip())
    for x in os.getenv("TG_ALLOWED_IDS", "").split(",")
    if x.strip().isdigit()
}
CONNECT_TIMEOUT = int(os.getenv("SSH_CONNECT_TIMEOUT", "15"))
CMD_TIMEOUT = int(os.getenv("SSH_CMD_TIMEOUT", "1800"))
# 留空 = 关闭主机密钥校验（开箱即用，但有中间人风险）；生产建议填 known_hosts 路径
KNOWN_HOSTS = os.getenv("SSH_KNOWN_HOSTS") or None
KEY_PATH = os.getenv("SSH_KEY_PATH") or None
PROXY_URL = os.getenv("TG_PROXY_URL") or None  # 大陆服务器连不上 Telegram 时填代理，如 http://127.0.0.1:7890

MAX_MSG = 1750
# 内存中保留的完整日志上限（字符），防止超长安装日志长期占内存；导出时取最新部分
MAX_LOG_CHARS = 2_000_000
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
# 交互式脚本常用 clear 清屏重绘菜单（\x1b[H 光标归位 / \x1b[2J 清屏）
CLEAR_RE = re.compile(r"\x1b\[H|\x1b\[2J|\x1b\[3J|\x1b\[J")
# 有些脚本（如 x-ui）不用 ANSI 清屏，而是用 echo 把整个菜单重复打印一遍。
# 检测到相同菜单标题第二次出现时，只保留最后一份，实现「新内容覆盖旧显示」。
# 注意：不能匹配裸的「主菜单」——脚本的「按 Enter 键返回主菜单...」提示语也含该词，
# 会被误判为菜单重绘，把前面的操作结果（规则列表/安装提示）全部截断删掉。
MENU_TITLE_RE = re.compile(
    r"[^\n]{0,24}(?:面板管理脚本|中转一键管理脚本|一键管理脚本|管理脚本|转发脚本)[^\n]*"
)


def collapse_menu_redraw(text: str) -> str:
    """菜单被重复打印时，只保留最后一份，避免聊天框里越堆越长。"""
    matches = list(MENU_TITLE_RE.finditer(text))
    if len(matches) >= 2 and matches[-1].start() - matches[-2].start() >= 80:
        return text[matches[-1].start():]
    return text

# 宝塔官方通用安装脚本（来自 bt.cn 官方博客），echo y 自动确认安装目录
BT_CMD = (
    "if [ -f /usr/bin/curl ]; then curl -sSO https://download.bt.cn/install/install_panel.sh; "
    "else wget -O install_panel.sh https://download.bt.cn/install/install_panel.sh; fi; "
    "echo y | bash install_panel.sh docscenter"
)

# 国际版宝塔 aaPanel 官方通用安装脚本
AAPANEL_CMD = (
    'URL=https://www.aapanel.com/script/install_6.0_en.sh && '
    'if [ -f /usr/bin/curl ]; then curl -ksSO "$URL"; '
    'else wget --no-check-certificate -O install_6.0_en.sh "$URL"; fi; '
    'bash install_6.0_en.sh aapanel'
)

# 其他预设安装命令
XUI_CMD = "bash <(curl -Ls https://raw.githubusercontent.com/NameQC/x-ui/master/install.sh)"
REALMT_CMD = "bash <(curl -sSL --retry 3 https://raw.githubusercontent.com/NameQC/realm_manager/main/realm_manager.sh)"
JUMPSERVER_CMD = "curl -sSL https://resource.fit2cloud.com/jumpserver/jumpserver/releases/download/v3.10.23/quick_start.sh | bash"

# 查看所有监听端口与防火墙放行规则
PORTS_CMD = (
    "echo '===== 监听中的端口 (ss/netstat) ====='; "
    "ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null; "
    "echo '===== 防火墙放行规则 ====='; "
    "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi active; then ufw status numbered; "
    "fi; "
    "if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then "
    "echo '--- firewalld ---'; firewall-cmd --list-all; fi; "
    "echo '===== iptables INPUT ====='; iptables -S INPUT 2>/dev/null | head -60"
)

# 节点脚本：CentOS 用 yum；Ubuntu/Debian 自动换成 apt（脚本本身支持两者）
NODE_CMD_YUM = '''yum install wget -y
bash -c "$(curl -fsSL https://raw.githubusercontent.com/NameQC/Work-L2TP/master/l2tp-modern.sh)"'''

NODE_CMD_APT = '''apt-get update -y && apt-get install -y wget
bash -c "$(curl -fsSL https://raw.githubusercontent.com/NameQC/Work-L2TP/master/l2tp-modern.sh)"'''

# 一键安装时自动回答交互式提问；留空即采用脚本默认值
AUTO_RULES = [
    ("请输入ip范围", os.getenv("L2TP_IPRANGE", "") + "\n"),
    ("请输入预共享密钥", os.getenv("L2TP_PSK", "") + "\n"),
    ("请输入用户名", os.getenv("L2TP_USER", "") + "\n"),
    ("'s 密码", os.getenv("L2TP_PASS", "") + "\n"),
    ("(y/n)", "y\n"),
    ("[y/n]", "y\n"),
    ("y/N", "y\n"),
    ("Press any key to start", "\n"),
]

# 纯导航类提示（如「按 Enter 键返回主菜单...」）需要可重复应答：
# 脚本每个操作后都会再问一次，不能用 seen 去重。应答后从 scan 中移除该片段，防止同一批输出反复触发。
REPEAT_RULES = [
    ("按 Enter 键", "\n"),
    ("按ENTER键", "\n"),
    ("Press Enter", "\n"),
]

# ============================ 键盘 ============================
# 固定键盘：开放端口/搭建宝塔/搭建节点 已移入斜杠命令菜单；新增 Enter 用于交互式脚本
KEYBOARD = ReplyKeyboardMarkup(
    [
        [KeyboardButton("ssh登录"), KeyboardButton("断开登录")],
        [KeyboardButton("Enter"), KeyboardButton("Ctrl+C")],
        [KeyboardButton("导出日志")],
    ],
    resize_keyboard=True,
)
RUN_KEYBOARD = ReplyKeyboardMarkup(
    [
        [KeyboardButton("Enter"), KeyboardButton("Ctrl+C"), KeyboardButton("断开登录")],
        [KeyboardButton("返回"), KeyboardButton("导出日志")],
    ],
    resize_keyboard=True,
)
CANCEL_KEYBOARD = ReplyKeyboardMarkup(
    [
        [KeyboardButton("Enter"), KeyboardButton("Ctrl+C")],
        [KeyboardButton("取消")],
    ],
    resize_keyboard=True,
)
# 搭建类命令执行前的二次确认键盘
CONFIRM_KEYBOARD = ReplyKeyboardMarkup(
    [[KeyboardButton("确认"), KeyboardButton("按错了")]],
    resize_keyboard=True,
)

# 需要二次确认的搭建命令：命令名 -> (询问文案, 执行标签)
CONFIRM_ACTIONS = {
    "bt": ("是否开始搭建宝塔面板", "搭建宝塔"),
    "aapanel": ("是否开始搭建宝塔国际版面板", "安装国际版宝塔"),
    "xui": ("是否开始搭建x-ui", "搭建x-ui"),
    "realmt": ("是否开始执行Realmt", "Realmt端口转发"),
    "jumpserver": ("是否开始搭建jumpserver堡垒系统", "jumpserver堡垒"),
    "l2tp": ("是否开始搭建l2tp", "搭建L2TP"),
}

log = logging.getLogger("tg-ssh-bot")


# ============================ 工具函数 ============================
def clean(text: str) -> str:
    return ANSI_RE.sub("", text or "").replace("\r", "")


def split_text(text: str) -> list[str]:
    text = text or ""
    out: list[str] = []
    while len(text) > MAX_MSG:
        cut = text.rfind("\n", 0, MAX_MSG)
        if cut < MAX_MSG // 2:
            cut = MAX_MSG
        out.append(text[:cut])
        text = text[cut:]
    out.append(text)
    return out


async def send_chunks(
    bot: Bot,
    chat_id: int,
    text: str,
    first=None,
) -> None:
    """first 为首个分片使用的发送函数（例如 update.message.reply_text）。"""
    for i, part in enumerate(split_text(clean(text))):
        if not part.strip():
            continue
        try:
            if i == 0 and first is not None:
                await first(part)
            else:
                await bot.send_message(chat_id=chat_id, text=part)
        except Exception as exc:
            log.warning("发送消息失败: %s", exc)
        await asyncio.sleep(0.05)


def parse_login(text: str):
    """支持两种格式：
    1) host port user password   （端口可省略则默认22：host user password）
    2) JSON: {"host":"1.2.3.4","port":22,"user":"root","password":"xxx","key":"/path/id_rsa"}
    """
    text = text.strip()
    if text.startswith("{"):
        data = json.loads(text)
        host = data.get("host") or data.get("ip")
        port = int(data.get("port", 22))
        user = data.get("user") or data.get("username")
        password = data.get("password")
        key = data.get("key") or data.get("key_path") or KEY_PATH
    else:
        parts = text.replace(",", " ").split()
        if len(parts) == 3:
            host, user, password = parts
            port = 22
            key = KEY_PATH
        elif len(parts) >= 4:
            host, port, user, password = parts[:4]
            port = int(port)
            key = KEY_PATH
        else:
            raise ValueError("格式应为：IP 端口 用户名 密码")
    if not host or not user:
        raise ValueError("缺少 host 或 user")
    if not password and not key:
        raise ValueError("需提供密码，或在 JSON 中提供私钥路径 key")
    return host, port, user, password, key


def is_allowed(update: Update) -> bool:
    return bool(update.effective_user) and update.effective_user.id in ALLOWED_IDS


async def reject(update: Update) -> None:
    uid = update.effective_user.id if update.effective_user else "?"
    log.warning("拒绝未授权用户: %s", uid)
    await update.message.reply_text(
        f"⛔ 未授权。你的 Telegram ID 是 `{uid}`，请联系管理员加入白名单。",
        parse_mode="Markdown",
    )


# ============================ 命令处理 ============================
async def on_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    await update.message.reply_text(
        "🤖 SSH 运维机器人\n\n"
        "【第一步】点「ssh登录」，然后按下面任一格式发送登录信息：\n"
        "  · 普通格式：`1.2.3.4 22 root 你的密码`\n"
        "  · 省略端口：`1.2.3.4 root 你的密码`\n"
        "  · 私钥登录：`{\"host\":\"1.2.3.4\",\"user\":\"root\",\"key\":\"/home/tgsshbot/.ssh/id_ed25519\"}`\n\n"
        "【第二步】登录成功后，直接把任意命令发到聊天框即可执行，输出实时回传。\n"
        "脚本提问时（y/n、用户名、密码等）也直接把答案发到聊天框。\n\n"
        "【按钮】ssh登录 / 断开登录 / Enter / Ctrl+C / 导出日志\n"
        "Enter：向服务器发送回车（脚本提示「按 Enter 继续/返回主菜单」时点它）。\n"
        "Ctrl+C：中止当前正在执行的命令；未执行任何命令时按下无效果。\n"
        "导出日志：把最近一次命令的完整输出作为 txt 文件发给你，不在服务器执行任何命令。\n\n"

        "其他：/id 查看自己的 ID，/disconnect 断开连接",
        reply_markup=KEYBOARD,
        parse_mode="Markdown",
    )


async def on_id(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(f"你的 Telegram ID: `{update.effective_user.id}`", parse_mode="Markdown")


async def ask_login(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    context.user_data["state"] = "wait_login"
    await update.message.reply_text(
        "🔑 请发送服务器登录信息（密码只保存在内存中，不会写日志）：\n"
        "`IP 端口 用户名 密码`  例如 `1.2.3.4 22 root mypass`",
        reply_markup=KEYBOARD,
        parse_mode="Markdown",
    )


async def gather_server_info(conn: asyncssh.SSHClientConnection) -> str:
    """采集服务器简要信息，纯文本返回（避免 Markdown 实体解析问题）。"""
    try:
        res = await asyncio.wait_for(
            conn.run(
                "echo '主机名': $(hostname 2>/dev/null); "
                "echo '当前用户': $(whoami 2>/dev/null); "
                "echo '内网IP': $(hostname -I 2>/dev/null); "
                "echo '系统': $(. /etc/os-release 2>/dev/null && echo $PRETTY_NAME); "
                "echo '运行时间': $(uptime -p 2>/dev/null || uptime)",
                check=False,
            ),
            timeout=15,
        )
        return clean(res.stdout or "").strip() or "未获取到服务器信息"
    except Exception as exc:
        return f"获取信息失败：{exc}"


async def do_login(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str) -> None:
    try:
        host, port, user, password, key = parse_login(text)
    except Exception as exc:
        await update.message.reply_text(
            f"❌ 登录信息格式错误：{exc}\n请按 `IP 端口 用户名 密码` 发送。",
            parse_mode="Markdown",
            reply_markup=KEYBOARD,
        )
        return

    notice = await update.message.reply_text(f"🔌 正在连接 {user}@{host}:{port} …")
    kwargs = {
        "host": host,
        "port": port,
        "username": user,
        "known_hosts": KNOWN_HOSTS,
        "connect_timeout": CONNECT_TIMEOUT,
        # SSH 心跳保活：防止云服务器/NAT 在空闲十几秒后重置连接
        "keepalive_interval": 10,
        "keepalive_count_max": 6,
        "tcp_keepalive": True,
    }
    if key:
        kwargs["client_keys"] = [os.path.expanduser(key)]
    if password:
        kwargs["password"] = password
    try:
        conn = await asyncssh.connect(**kwargs)
    except Exception as exc:
        fail_text = (
            f"❌ 登录失败：{type(exc).__name__}: {exc}\n"
            "请检查 IP、端口、用户名、密码/私钥是否正确，以及服务器是否开放 SSH。"
        )
        try:
            await notice.edit_text(fail_text)
        except Exception:
            await update.message.reply_text(fail_text, reply_markup=KEYBOARD)
        return

    old = context.user_data.get("ssh")
    if old is not None:
        try:
            old.close()
        except Exception:
            pass
    context.user_data["ssh"] = conn
    context.user_data["state"] = "connected"
    context.user_data["host"] = f"{user}@{host}:{port}"

    # 登录成功：立即采集并展示服务器信息；纯文本避免 Markdown 实体解析报错
    server_info = await gather_server_info(conn)
    success_text = (
        f"✅ 登录成功！已连接 {context.user_data['host']}\n"
        f"{server_info}\n"
        "现在直接发送命令即可执行，输出会实时回传。"
    )
    try:
        await notice.edit_text(success_text)
    except Exception as exc:
        log.warning("更新登录提示失败，改为新消息：%s", exc)
        await update.message.reply_text(success_text, reply_markup=KEYBOARD)


async def disconnect(update: Update, context: ContextTypes.DEFAULT_TYPE, announce: bool = True) -> None:
    task = context.user_data.pop("task", None)
    if task is not None and not task.done():
        task.cancel()
    proc = context.user_data.pop("proc", None)
    if proc is not None:
        try:
            proc.kill()
        except Exception:
            pass
    conn = context.user_data.pop("ssh", None)
    if conn is not None:
        try:
            conn.close()
            await asyncio.wait_for(conn.wait_closed(), 5)
        except Exception:
            pass
    context.user_data["state"] = "idle"
    context.user_data.pop("busy", None)
    if announce:
        await update.message.reply_text("🔌 已断开服务器连接。", reply_markup=KEYBOARD)


async def append_output_note(context: ContextTypes.DEFAULT_TYPE, note: str) -> None:
    """把交互提示并入输出缓冲；只改数据，由 stream_process 统一刷新同一条消息。
    绝不在本函数里 edit/reply，否则会与 flush 竞争、触发多条消息。"""
    data = context.user_data.get("last_output", "")
    new_text = data + note
    context.user_data["last_output"] = new_text
    # 缓存到 pending_notes，供 stream_process 循环合并进 all_output 后统一刷新
    context.user_data["pending_notes"] = context.user_data.get("pending_notes", "") + note


async def stream_process(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    proc: asyncssh.SSHClientProcess,
    conn: asyncssh.SSHClientConnection,
    label: str,
    status_msg,
    auto_answer: bool = True,
) -> None:
    """实时读取 PTY 输出、按需自动回答交互提问，所有输出合并到同一条消息。"""
    # 服务器反馈全部累积到这一条消息里，不再拆成多条发送
    hint = (
        "若脚本提问，直接把答案发到聊天框；常用提问已自动应答。\n\n"
        if auto_answer
        else "⚠️ 本命令不自动应答：脚本提问时请直接在聊天框输入答案\n"
             "（IP 范围 / 预共享密钥 / 用户名 / 密码等），\n"
             "遇到「Press any key」可点「Enter」按钮。\n\n"
    )
    all_output = f"🚀 开始执行「{label}」，输出实时推送。\n{hint}"
    scan = ""
    seen: set[str] = set()
    started = time.monotonic()
    last_flush = started
    last_sent = ""
    # Telegram 单条消息硬上限 4096 字符，留余量给截断提示
    DISPLAY_LIMIT = 1900
    # screen = 当前显示层：遇到脚本 clear 清屏时重置为新内容（不接着旧的往下堆）
    # all_output = 完整日志层：始终累积，供「导出日志」打包，不受清屏影响
    screen = ""
    context.user_data["last_output"] = all_output
    context.user_data["last_label"] = label

    def display_text(tail: str = "") -> str:
        # 菜单被 echo 重复打印时（x-ui 等无 ANSI 清屏），只显示最后一份
        combined = collapse_menu_redraw(screen) + tail
        if len(combined) > DISPLAY_LIMIT:
            kept = combined[-DISPLAY_LIMIT:]
            return f"[仅显示最新一屏，完整内容请点「导出日志」]\n{kept}"
        return combined

    # 用可变容器持有输出消息，编辑失败时可整体替换为新消息
    msg_ref = [status_msg]

    pending_flush: asyncio.Task | None = None

    async def _delayed_flush() -> None:
        """节流期内收到首批输出时，保证这批输出最终一定被推送。"""
        nonlocal pending_flush
        try:
            await asyncio.sleep(0.6)
            await flush(force=True)
        except asyncio.CancelledError:
            pass
        finally:
            pending_flush = None

    def schedule_flush() -> None:
        """收到输出但处于节流期时，安排一次延迟强制刷新。"""
        nonlocal pending_flush
        if time.monotonic() - last_flush < 1.0 and (pending_flush is None or pending_flush.done()):
            pending_flush = asyncio.create_task(_delayed_flush())

    async def flush(force: bool = False, tail: str = "") -> None:
        nonlocal last_flush, last_sent
        now = time.monotonic()
        if not force and now - last_flush < 1.0:
            return
        text = display_text(tail)
        if text == last_sent:
            return
        try:
            # 始终编辑同一条消息：整段输出在一条对话框里滚动更新
            await msg_ref[0].edit_text(text)
            last_sent = text
            last_flush = now
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # 「内容未变」是正常情况（Telegram 会拒绝重复编辑），视为已同步，绝不再发消息
            if "not modified" in str(exc).lower():
                last_sent = text
                last_flush = now
                return
            # 真正不可编辑（消息被删/找不到）→ 才新发一条，后续继续滚动它
            log.warning("输出消息不可编辑，改发新消息: %s", exc)
            try:
                new_msg = await update.message.reply_text(text)
                msg_ref[0] = new_msg
                context.user_data["output_msg"] = new_msg
                last_sent = text
                last_flush = now
            except Exception as exc2:
                log.warning("补发输出消息也失败: %s", exc2)

    try:
        while True:
            # 合并 Ctrl+C / 输入等交互提示（这些由 append_output_note 写入）
            pending = context.user_data.pop("pending_notes", "")
            if pending:
                all_output += pending
                screen += pending
                context.user_data["last_output"] = all_output
                schedule_flush()
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(2048), timeout=1.0)
            except asyncio.TimeoutError:
                chunk = ""
            if chunk:
                if CLEAR_RE.search(chunk):
                    # 清屏前先把当前画面强制推送出去：脚本「输出结果 → 立即 clear 重绘菜单」
                    # 时，若不做这一步，结果会被 1 秒节流吞掉，从未显示，看起来像没反应
                    await flush(force=True)
                    screen = ""
                c = clean(chunk)
                all_output += c
                screen += c
                if len(all_output) > MAX_LOG_CHARS:
                    all_output = "[日志过长，仅保留最新部分]\n" + all_output[-MAX_LOG_CHARS:]
                if len(screen) > DISPLAY_LIMIT:
                    screen = screen[-DISPLAY_LIMIT:]
                context.user_data["last_output"] = all_output
                scan += c
                if len(scan) > 2000:
                    scan = scan[-1000:]
                # auto_answer=False 时不自动回答，交给用户在聊天框里逐项输入
                if auto_answer:
                    for pattern, answer in AUTO_RULES:
                        if pattern not in seen and pattern in scan:
                            seen.add(pattern)
                            try:
                                proc.stdin.write(answer)
                            except Exception as exc:
                                log.warning("自动应答失败 %s: %s", pattern, exc)
                    # 可重复导航提示（按 Enter 继续/返回主菜单）：应答后从 scan 移除，防同一批输出反复触发
                    for pattern, answer in REPEAT_RULES:
                        if pattern in scan:
                            # 先把操作结果画面推送到聊天框并停留 2 秒，再自动回车返回主菜单；
                            # 否则脚本收到回车后立刻 clear 清屏，结果（安装提示/规则列表等）
                            # 会被冲掉从未显示，看起来像「选了没反应」
                            await flush(force=True)
                            await asyncio.sleep(2.0)
                            try:
                                proc.stdin.write(answer)
                            except Exception as exc:
                                log.warning("自动应答失败 %s: %s", pattern, exc)
                            scan = scan.replace(pattern, "")
                await flush()
                # 若被节流跳过（脚本停在 read 等待输入、后续再无输出），保证这批也推出去
                schedule_flush()
            if not chunk and proc.exit_status is not None:
                break
            if time.monotonic() - started > CMD_TIMEOUT:
                note = f"\n[已超时 {CMD_TIMEOUT}s，强制终止]"
                all_output += note
                screen += note
                context.user_data["last_output"] = all_output
                try:
                    proc.kill()
                except Exception:
                    pass
                break
        code = proc.exit_status
        if context.user_data.get("ssh") is conn:
            end_note = (
                f"\n\n✅ 「{label}」执行结束，退出码 {code}，"
                f"耗时 {int(time.monotonic() - started)}s。"
            )
            all_output += end_note
            screen += end_note
            context.user_data["last_output"] = all_output
        # 结束状态已追加在输出消息末尾，不再单独发提示（保持一条对话框）
        await flush(force=True)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        log.exception("输出流异常: %s", exc)
        err_text = (screen or all_output) + f"\n⚠️ 输出流异常：{exc}"
        try:
            await msg_ref[0].edit_text(err_text)
        except Exception:
            try:
                new_msg = await update.message.reply_text(err_text)
                msg_ref[0] = new_msg
                context.user_data["output_msg"] = new_msg
            except Exception:
                pass
    finally:
        if context.user_data.get("ssh") is conn:
            context.user_data["state"] = "connected"
        context.user_data.pop("proc", None)
        context.user_data.pop("task", None)
        context.user_data.pop("busy", None)
        context.user_data.pop("pending_notes", None)


async def start_process(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    cmd: str,
    label: str,
    auto_answer: bool = True,
) -> None:
    conn = context.user_data.get("ssh")
    # 检测连接是否已被服务器/NAT 重置，避免拿死连接执行命令
    if conn is None or getattr(conn, "is_closed", lambda: False)():
        context.user_data.pop("ssh", None)
        context.user_data["state"] = "idle"
        await update.message.reply_text(
            "⚠️ SSH 连接已断开（服务器可能因空闲重置了连接），请重新点「ssh登录」。",
            reply_markup=KEYBOARD,
        )
        return
    if context.user_data.get("busy"):
        await update.message.reply_text("⏳ 当前还有命令在执行，请等待结束或点「断开登录」。")
        return

    # 一条命令只占一条对话框：输出消息全程无键盘、滚动 edit。
    # 首页键盘本身已含 Ctrl+C / 断开登录，无需再发切换键盘的消息。
    status = await update.message.reply_text("⏳ 等待服务器输出…")
    context.user_data["output_msg"] = status
    context.user_data["busy"] = True
    context.user_data["state"] = "running"
    try:
        # term_type 必须指定：L2TP 脚本会通过 /dev/tty 读按键，没有 PTY 会直接失败
        proc = await conn.create_process(cmd, term_type="xterm-256color")
    except Exception as exc:
        context.user_data["busy"] = False
        context.user_data["state"] = "connected"
        err_text = f"❌ 无法启动命令：{type(exc).__name__}: {exc}\n如连接已断开请重新登录。"
        try:
            await status.edit_text(err_text)
        except Exception:
            await update.message.reply_text(err_text, reply_markup=KEYBOARD)
        return

    context.user_data["proc"] = proc
    task = asyncio.create_task(
        stream_process(update, context, proc, conn, label, status, auto_answer)
    )
    context.user_data["task"] = task


async def export_log(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """把最近一次命令的完整输出打包成 txt 发给用户，不接触远端服务器。"""
    data = context.user_data.get("last_output") or ""
    if not data.strip():
        await update.message.reply_text(
            "📭 暂无可导出的日志，请先执行一条命令。", reply_markup=KEYBOARD
        )
        return
    label = context.user_data.get("last_label") or "log"
    safe = re.sub(r"[^\w\u4e00-\u9fa5-]+", "_", label).strip("_")[:30] or "log"
    filename = f"ssh_{safe}_{time.strftime('%Y%m%d_%H%M%S')}.txt"
    # 加 UTF-8 BOM，兼容 Windows 记事本；完整日志最多保留 MAX_LOG_CHARS 字符
    bio = BytesIO(("\ufeff" + data).encode("utf-8"))
    bio.name = filename
    try:
        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=bio,
            filename=filename,
            caption=f"📄 日志已导出：{len(data)} 字符（{label}）",
        )
    except Exception as exc:
        log.warning("导出日志失败: %s", exc)
        await update.message.reply_text(f"❌ 导出日志失败：{exc}")


def os_family_command(family: str, port: int) -> str:
    """按系统族生成开放端口命令，同时放行 TCP 与 UDP。"""
    if family == "yum":
        return f"""if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port={port}/tcp && firewall-cmd --permanent --add-port={port}/udp && firewall-cmd --reload
elif command -v iptables >/dev/null 2>&1; then
  iptables -I INPUT -p tcp --dport {port} -j ACCEPT && iptables -I INPUT -p udp --dport {port} -j ACCEPT && (service iptables save >/dev/null 2>&1 || true)
else
  yum install -y firewalld >/dev/null && systemctl enable --now firewalld && firewall-cmd --permanent --add-port={port}/tcp && firewall-cmd --permanent --add-port={port}/udp && firewall-cmd --reload
fi"""
    return f"""if command -v ufw >/dev/null 2>&1; then
  ufw allow {port}/tcp && ufw allow {port}/udp
elif command -v iptables >/dev/null 2>&1; then
  iptables -I INPUT -p tcp --dport {port} -j ACCEPT && iptables -I INPUT -p udp --dport {port} -j ACCEPT && (netfilter-persistent save >/dev/null 2>&1 || true)
else
  apt-get update -y >/dev/null && apt-get install -y ufw >/dev/null && ufw --force enable && ufw allow {port}/tcp && ufw allow {port}/udp
fi"""


async def open_port(update: Update, context: ContextTypes.DEFAULT_TYPE, port: int) -> None:
    conn = context.user_data.get("ssh")
    if conn is None:
        context.user_data["state"] = "idle"
        await update.message.reply_text("⚠️ 请先登录服务器。", reply_markup=KEYBOARD)
        return
    family = "apt"
    try:
        res = await asyncio.wait_for(
            conn.run("[ -f /etc/redhat-release ] && echo yum || echo apt", check=False),
            timeout=10,
        )
        family = clean(res.stdout or "").strip()
    except Exception:
        pass
    label = "CentOS/RHEL（firewalld / iptables）" if family == "yum" else "Ubuntu/Debian（ufw / iptables）"
    await update.message.reply_text(f"🔍 检测到系统：{label}\n正在开放 {port}/tcp 与 {port}/udp …")
    await start_process(update, context, os_family_command(family, port), f"开放端口 {port}")


async def on_connected_command(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str) -> None:
    state = context.user_data.get("state", "idle")

    if state == "running":
        if text == "断开登录":
            await disconnect(update, context)
            return
        if text == "导出日志":
            await export_log(update, context)
            return
        if text == "返回":
            await update.message.reply_text(
                "↩️ 已返回首页按钮（命令仍在后台执行，可用 /server 查看状态）。",
                reply_markup=KEYBOARD,
            )
            return
        if text in ("状态", "ssh登录"):
            await update.message.reply_text(
                "🟢 命令仍在执行中，输出会持续推送；如需中止请点「Ctrl+C」或「断开登录」。"
            )
            return
        # Enter 按钮：向远端 PTY 发送换行，用于"按 Enter 继续 / 返回主菜单"等交互。
        # 成功时不追加任何提示文字：脚本收到回车后输出（菜单重绘/下一步提示）
        # 会自然连着显示在输出消息里，无需「已发送 Enter」这类多余字样。
        if text == "Enter":
            proc = context.user_data.get("proc")
            if proc is None:
                await update.message.reply_text("⚠️ 当前没有正在执行的命令。")
                return
            try:
                proc.stdin.write("\n")
            except Exception as exc:
                await append_output_note(context, f"\n❌ 发送 Enter 失败：{exc}")
            return
        if text == "Ctrl+C":
            proc = context.user_data.get("proc")
            if proc is None:
                await update.message.reply_text("⚠️ 当前没有正在执行的命令，无需 Ctrl+C。")
                return
            try:
                proc.stdin.write("\x03")
                await append_output_note(context, "\n⌨️ 已发送 Ctrl+C（SIGINT）")
            except Exception as exc:
                await append_output_note(context, f"\n❌ 发送 Ctrl+C 失败：{exc}")
            return
        proc = context.user_data.get("proc")
        if proc is None:
            await update.message.reply_text("⚠️ 当前没有正在执行的命令，请重新发送命令。")
            return
        try:
            # 成功时不追加提示：PTY 会回显输入内容，脚本响应也会连着输出显示
            proc.stdin.write(text + "\n")
        except Exception as exc:
            await append_output_note(context, f"\n❌ 输入失败：{exc}")
        return

    # 二次确认状态：搭建类命令需先点「确认」，点「按错了」则删除询问框并取消
    if state == "wait_confirm":
        if text == "按错了":
            msg = context.user_data.pop("confirm_msg", None)
            context.user_data["state"] = "connected" if context.user_data.get("ssh") else "idle"
            # 删除询问框（机器人发的那条确认消息）
            if msg is not None:
                try:
                    await msg.delete()
                except Exception:
                    pass
            # 同时删除用户点「按错了」的这条消息，保持聊天干净
            try:
                await update.message.delete()
            except Exception:
                pass
            await context.bot.send_message(
                chat_id=update.effective_chat.id,
                text="已取消，未执行任何命令。",
                reply_markup=KEYBOARD,
            )
            return
        if text == "确认":
            action = context.user_data.pop("confirm_action", None)
            confirm_msg = context.user_data.pop("confirm_msg", None)
            if not action:
                context.user_data["state"] = "connected" if context.user_data.get("ssh") else "idle"
                await update.message.reply_text("确认信息已失效，请重新发送命令。", reply_markup=KEYBOARD)
                return
            # 删掉「确认 / 按错了」询问框，保持聊天干净（与「按错了」分支一致）
            if confirm_msg is not None:
                try:
                    await confirm_msg.delete()
                except Exception:
                    pass
            _, label = CONFIRM_ACTIONS[action]
            # 关键：确认后必须立刻切换底部键盘。回复键盘是「粘性」的，
            # 输出消息本身不带键盘（为保持单条滚动输出），若这里不发一条
            # 带键盘的消息，底部会一直停留在「确认 / 按错了」。
            # 注意不能用 edit 改键盘：Telegram 的 editMessageText 不支持
            # 更换 ReplyKeyboardMarkup，只能新发一条带键盘的消息。
            await context.bot.send_message(
                chat_id=update.effective_chat.id,
                text=(
                    f"✅ 已确认，开始执行「{label}」\n"
                    "⌨️ 执行键盘：Enter / Ctrl+C / 返回 / 断开登录 / 导出日志"
                ),
                reply_markup=RUN_KEYBOARD,
            )
            context.user_data["state"] = "connected"
            await execute_confirmed(update, context, action)
            return
        await update.message.reply_text(
            "请点「确认」开始执行，或点「按错了」取消。", reply_markup=CONFIRM_KEYBOARD
        )
        return

    # 「返回」：非执行状态下回到首页键盘
    if text == "返回":
        context.user_data["state"] = "connected" if context.user_data.get("ssh") else "idle"
        await update.message.reply_text("↩️ 已返回首页按钮。", reply_markup=KEYBOARD)
        return

    # 「导出日志」：执行中或空闲时都可导出最近一次命令的完整输出
    if text == "导出日志":
        await export_log(update, context)
        return

    # 「ssh登录」按钮：无论当前什么状态，都进入登录信息输入态
    if text == "ssh登录":
        context.user_data["state"] = "wait_login"
        await update.message.reply_text(
            "🔑 请发送服务器登录信息（密码只保存在内存中，不会写日志）：\n"
            "`IP 端口 用户名 密码`  例如 `1.2.3.4 22 root mypass`",
            parse_mode="Markdown",
            reply_markup=KEYBOARD,
        )
        return

    if state == "wait_login":
        if text in ("Ctrl+C", "Enter"):
            await update.message.reply_text("🔑 请先完成服务器登录，再执行该操作。")
            return
        await do_login(update, context, text)
        return

    if state == "wait_port":
        if text == "取消":
            context.user_data["state"] = "connected" if context.user_data.get("ssh") else "idle"
            await update.message.reply_text("已取消。", reply_markup=KEYBOARD)
            return
        if text == "Ctrl+C":
            await update.message.reply_text("当前没有正在执行的命令，无需 Ctrl+C。")
            return
        if text == "Enter":
            await update.message.reply_text("请输入 1-65535 的数字端口，或点「取消」。", reply_markup=CANCEL_KEYBOARD)
            return
        if not text.strip().isdigit() or not (1 <= int(text.strip()) <= 65535):
            await update.message.reply_text(
                "⚠️ 请输入 1-65535 的数字端口，或点「取消」。", reply_markup=CANCEL_KEYBOARD
            )
            return
        await open_port(update, context, int(text.strip()))
        return

    if state != "connected" or context.user_data.get("ssh") is None:
        await update.message.reply_text(
            "⚠️ 尚未登录服务器，请先点「ssh登录」。", reply_markup=KEYBOARD
        )
        return

    if text == "Ctrl+C":
        await update.message.reply_text("当前没有正在执行的命令，无需 Ctrl+C。")
        return

    # 旧键盘缓存里可能还残留这三个按钮文字，拦截并引导到菜单命令，避免被当命令发给服务器
    if text in ("开放端口", "搭建宝塔", "搭建节点"):
        hint = {
            "开放端口": "/openport",
            "搭建宝塔": "/bt",
            "搭建节点": "/L2TP",
        }[text]
        await update.message.reply_text(
            f"「{text}」已移入输入框左侧菜单，请发送 {hint}（或点输入框旁的「菜单」选择）。",
            reply_markup=KEYBOARD,
        )
        return

    await start_process(update, context, text, "自定义命令")


async def on_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    text = update.message.text or ""
    if text == "断开登录":
        await disconnect(update, context)
        return
    await on_connected_command(update, context, text)


async def on_disconnect_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    await disconnect(update, context)


# ============================ 斜杠命令 ============================
async def run_preset(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    cmd: str,
    label: str,
) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    await start_process(update, context, cmd, label)


async def ask_confirm(
    update: Update, context: ContextTypes.DEFAULT_TYPE, action: str
) -> None:
    """搭建类命令先询问确认，附「确认 / 按错了」按钮。"""
    if not is_allowed(update):
        await reject(update)
        return
    conn = context.user_data.get("ssh")
    if conn is None or getattr(conn, "is_closed", lambda: False)():
        await update.message.reply_text(
            "⚠️ 请先点「ssh登录」连接服务器。", reply_markup=KEYBOARD
        )
        return
    if context.user_data.get("busy"):
        await update.message.reply_text("⏳ 当前还有命令在执行，请等待结束或点「断开登录」。")
        return
    question, _ = CONFIRM_ACTIONS[action]
    msg = await update.message.reply_text(
        f"❓ {question}\n\n请点「确认」开始执行，或点「按错了」取消。",
        reply_markup=CONFIRM_KEYBOARD,
    )
    context.user_data["state"] = "wait_confirm"
    context.user_data["confirm_action"] = action
    context.user_data["confirm_msg"] = msg


async def execute_confirmed(
    update: Update, context: ContextTypes.DEFAULT_TYPE, action: str
) -> None:
    """用户点「确认」后，真正执行对应的搭建命令。"""
    question, label = CONFIRM_ACTIONS[action]
    if action == "l2tp":
        conn = context.user_data.get("ssh")
        os_hint = ""
        try:
            res = await asyncio.wait_for(
                conn.run("[ -f /etc/redhat-release ] && echo yum || echo apt", check=False),
                timeout=10,
            )
            os_hint = clean(res.stdout or "").strip()
        except Exception:
            pass
        cmd = NODE_CMD_YUM if os_hint == "yum" else NODE_CMD_APT
        # L2TP 脚本会逐项询问 IP 范围/密钥/账号，必须留给用户手动输入，
        # 否则空行会被当成默认值一路跑下去，最终因缺少 nss 依赖编译失败
        await start_process(update, context, cmd, label, auto_answer=False)
        return
    presets = {
        "bt": BT_CMD,
        "aapanel": AAPANEL_CMD,
        "xui": XUI_CMD,
        "realmt": REALMT_CMD,
        "jumpserver": JUMPSERVER_CMD,
    }
    await run_preset(update, context, presets[action], label)


async def on_aapanel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await ask_confirm(update, context, "aapanel")


async def on_xui(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await ask_confirm(update, context, "xui")


async def on_realmt(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await ask_confirm(update, context, "realmt")


async def on_jumpserver(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await ask_confirm(update, context, "jumpserver")


async def on_ports(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await run_preset(update, context, PORTS_CMD, "查看已开放端口")


async def on_bt(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """搭建宝塔面板（国内版官方脚本）。"""
    await ask_confirm(update, context, "bt")


async def on_l2tp(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """搭建 L2TP 节点：按远端系统自动选择 yum/apt 命令。"""
    await ask_confirm(update, context, "l2tp")


async def on_openport(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """开放端口：进入端口输入流程。"""
    if not is_allowed(update):
        await reject(update)
        return
    conn = context.user_data.get("ssh")
    if conn is None or getattr(conn, "is_closed", lambda: False)():
        await update.message.reply_text(
            "⚠️ 请先点「ssh登录」连接服务器。", reply_markup=KEYBOARD
        )
        return
    context.user_data["state"] = "wait_port"
    await update.message.reply_text(
        "请输入需要开放的端口（1-65535 的数字，将同时开放 TCP 和 UDP，或点「取消」）：",
        reply_markup=CANCEL_KEYBOARD,
    )


async def on_server_info(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_allowed(update):
        await reject(update)
        return
    conn = context.user_data.get("ssh")
    if conn is None:
        await update.message.reply_text(
            "目前未登录服务器，请先点「ssh登录」。", reply_markup=KEYBOARD
        )
        return
    status = await update.message.reply_text("🔍 正在获取已登录服务器信息…")
    detail = await gather_server_info(conn)
    text = f"🖥️ 当前已登录服务器：{context.user_data.get('host', '未知')}\n{detail}"
    try:
        await status.edit_text(text)
    except Exception:
        await update.message.reply_text(text, reply_markup=KEYBOARD)


async def on_any_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """兜底处理 Telegram 未识别为 command 实体的斜杠指令（如 /x-ui）。"""
    text = (update.message.text or "").strip()
    name = text.split()[0].lstrip("/").lower().split("@")[0]
    mapping = {
        "aapanel": on_aapanel,
        "xui": on_xui,
        "x-ui": on_xui,
        "realmt": on_realmt,
        "jumpserver": on_jumpserver,
        "ports": on_ports,
        "bt": on_bt,
        "l2tp": on_l2tp,
        "openport": on_openport,
        "openports": on_openport,
        "server": on_server_info,
        "status": on_server_info,
    }
    handler = mapping.get(name)
    if handler is not None:
        await handler(update, context)
    else:
        await update.message.reply_text(
            "未知命令。发送 /start 查看可用命令及说明。"
        )


# ============================ 输入框左侧命令菜单 ============================
async def setup_bot_commands(application: Application) -> None:
    """机器人启动时自动设置输入框左侧的快捷命令菜单（无需 BotFather 手动配置）。"""
    commands = [
        BotCommand("start", "显示帮助与按钮"),
        BotCommand("server", "查看目前已登录的服务器信息"),
        BotCommand("ports", "查看服务器所有已开放端口"),
        BotCommand("openports", "开放指定端口"),
        BotCommand("bt", "搭建宝塔面板"),
        BotCommand("l2tp", "搭建L2TP"),
        BotCommand("aapanel", "安装国际版宝塔"),
        BotCommand("xui", "搭建x-ui"),
        BotCommand("realmt", "Realmt 端口转发"),
        BotCommand("jumpserver", "jumpserver堡垒"),
        BotCommand("id", "查看自己的 Telegram ID"),
        BotCommand("disconnect", "断开服务器连接"),
    ]
    try:
        await application.bot.set_my_commands(commands)
        log.info("已设置输入框命令菜单，共 %d 项", len(commands))
    except Exception as exc:
        log.warning("设置命令菜单失败：%s", exc)


# ============================ 启动 ============================
def main() -> None:
    if not BOT_TOKEN:
        sys.exit(
            f"缺少 TG_BOT_TOKEN。已尝试读取环境文件：{ENV_FILE}；"
            "请确认文件存在、属主为 tgsshbot、且 TG_BOT_TOKEN 已填写。"
        )
    if not ALLOWED_IDS:
        sys.exit("安全拒绝启动：必须配置 TG_ALLOWED_IDS（允许使用机器人的 Telegram 数字 ID）。")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    builder = ApplicationBuilder().token(BOT_TOKEN).concurrent_updates(True)
    if PROXY_URL:
        builder = builder.proxy_url(PROXY_URL)
    app: Application = builder.build()
    app.add_handler(CommandHandler(["start", "help"], on_help))
    app.add_handler(CommandHandler("id", on_id))
    app.add_handler(CommandHandler("ssh", ask_login))
    app.add_handler(CommandHandler("disconnect", on_disconnect_cmd))
    app.add_handler(CommandHandler("aapanel", on_aapanel))
    app.add_handler(CommandHandler("xui", on_xui))
    app.add_handler(CommandHandler(["realmt"], on_realmt))
    app.add_handler(CommandHandler("jumpserver", on_jumpserver))
    app.add_handler(CommandHandler("ports", on_ports))
    app.add_handler(CommandHandler("bt", on_bt))
    app.add_handler(CommandHandler(["L2TP", "l2tp"], on_l2tp))
    app.add_handler(CommandHandler(["openport", "openports"], on_openport))
    app.add_handler(CommandHandler(["server", "status"], on_server_info))
    app.add_handler(MessageHandler(filters.COMMAND, on_any_command))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_message))
    app.post_init = setup_bot_commands

    log.info("已加载环境文件: %s", ENV_FILE)
    log.info("机器人已启动，白名单 ID: %s", sorted(ALLOWED_IDS))
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
