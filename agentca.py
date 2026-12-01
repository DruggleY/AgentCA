#!/usr/bin/env python3
"""
agentca —— 给 AI Agent 签发短期 SSH 证书的签发服务 + 管理命令。

  agentca init                 初始化：生成 CA 密钥、配置文件、台账数据库
  agentca serve                启动签发服务（HTTP API，供 agent-cert 客户端调用）
  agentca watch                交互式审批：新申请到来时逐条询问 批准/拒绝
  agentca pending 列出待审批申请
  agentca approve N [--ttl] 批准第 N 号申请
  agentca deny N [--reason] 拒绝第 N 号申请
  agentca grant ... 预授权:生成授权令牌,范围内的申请自动签发
  agentca grants 列出有效的预授权
  agentca revoke-grant ID 作废预授权
  agentca servers 列出已登记的服务器(不含 IP)
  agentca servers --script --name NAME --out FILE 生成一次性服务器注册脚本
  agentca servers --remove NAME 移除登记
  agentca tokens --create/--revoke/--list 管理每个 Agent 的 API token
  agentca log 查看台账
  agentca revoke ...           吊销证书（session 同时吊销 grant/待审批并阻止新申请）
  agentca unblock-session S    解除该阻止
  agentca rebuild-krl          重建 KRL（恢复用）
  agentca host-cert ...        用独立主机 CA 签发 host certificate
  agentca host-certs           查看/吊销主机证书
  agentca ca-pubkey [--host]   打印用户/主机 CA 公钥

只依赖 Python 3.11+ 标准库和 ssh-keygen。
CA 私钥和数据库都在 AGENTCA_HOME（默认 ~/.agentca）下，请用一个 Agent 无法访问的
系统用户运行本程序（见 README）。
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "0.3.1"

HOME = Path(os.environ.get("AGENTCA_HOME", Path.home() / ".agentca")).expanduser()
CONFIG_PATH = HOME / "config.toml"
DB_PATH = HOME / "ledger.db"
AUDIT_PATH = HOME / "audit.log"
CA_KEY = HOME / "ca"
CA_PUB = HOME / "ca.pub"
HOST_CA_KEY = HOME / "host_ca"
HOST_CA_PUB = HOME / "host_ca.pub"

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$")
AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
NTFY_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
NTFY_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{1,512}$")
ALLOWED_KEY_TYPES = {
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
}
MAX_BODY = 16 * 1024
MAX_PENDING = 50
MAX_PENDING_PER_SESSION = 5
MAX_PENDING_PER_AGENT = 5
HOST_CERT_MAX_TTL = 365 * 86400

DEFAULT_CONFIG = """\
# agentca 配置文件

# 签发服务监听地址。Agent 在本机运行时保持 127.0.0.1；
# 需要远程访问时建议配合 TLS（下方 tls_cert/tls_key）或通过 SSH 隧道。
listen = "127.0.0.1:8740"

# 可选：客户端调用 API 时需携带的令牌（Authorization: Bearer ...）。
# 留空表示不校验（所有申请仍需审批或有效的预授权令牌）。
api_token = "{api_token}"

# 证书有效期：默认值与上限
default_ttl = "2h"
max_ttl = "8h"

# 单张证书最多包含多少个目标（host-*/group-*）
max_targets = 10

# 待审批申请超过这个时间未处理则自动过期
pending_timeout = "15m"

# 证书扩展。"clear" 先清空默认权限，再只开放需要的。
# 需要端口转发等能力时可加 "permit-port-forwarding" 等。
cert_options = ["clear", "permit-pty"]

# 可选：限制证书只能从这些来源地址使用（OpenSSH source-address 选项）
# source_address = "10.0.0.0/8,192.168.1.0/24"
source_address = ""

# 可信反向代理：只有来自这些地址的直连请求，才会采信 X-Forwarded-For。
# 默认不信任任何代理；使用 Caddy/nginx 时显式加入其回环/内网地址。
trusted_proxies = []

# 可选：服务器清单。非空时，只允许申请清单里的主机/分组，防止拼写错误或越界。
hosts = []
groups = []

# 服务器注册令牌：server-setup.sh --register-token 用它提交 servers 清单。
# 注册只写 name/groups/users，不写 IP；为空表示禁用自动注册。
server_register_token = "{server_register_token}"

# 签发服务的公开地址，用于生成一键注册脚本；例如 https://cca.example.com
server_url = ""

# 可选：手机审批（ntfy）。设为 "ntfy" 后，签发服务会向 ntfy_request_topic
# 发布申请，并订阅 ntfy_approval_topic 接收手机 Approve/Deny。
# 私有 ntfy 需要两个 topic 和两个 token，见 README。
# 公共 ntfy.sh 无 token 时设 ntfy_public = true：request topic 本身就是凭据，
# 知道 topic 的人能看到申请并点审批按钮；只用于测试或非敏感主机名。
approval_backend = ""
ntfy_public = false
approval_secret = "{approval_secret}"
ntfy_server = "https://ntfy.sh"
ntfy_request_topic = ""
ntfy_approval_topic = ""
ntfy_signer_token = ""
ntfy_phone_write_token = ""

# 新申请到来时执行的通知命令（参数列表，消息文本作为最后一个参数追加）。
# Linux 桌面: ["notify-send", "agentca"]   macOS: ["terminal-notifier", "-message"]
notify_command = []

# 吊销列表（KRL）文件路径，相对路径基于 AGENTCA_HOME
krl_path = "revoked.krl"

# 可选：启用 HTTPS
tls_cert = ""
tls_key = ""
"""


# --------------------------------------------------------------------------- #
# 工具函数
# --------------------------------------------------------------------------- #

def die(msg: str, code: int = 1) -> None:
    print(f"错误: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_duration(s: str | int) -> int:
    """'90s' '15m' '2h' '1d' '1h30m' -> 秒"""
    if isinstance(s, int):
        if s <= 0:
            raise ValueError("时长必须大于 0")
        return s
    s = s.strip().lower()
    if s.isdigit():
        value = int(s)
        if value <= 0:
            raise ValueError("时长必须大于 0")
        return value
    total, pos = 0, 0
    for m in re.finditer(r"(\d+)([smhdw])", s):
        if m.start() != pos:
            raise ValueError(f"无法解析时长: {s!r}")
        total += int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
        pos = m.end()
    if pos != len(s) or total <= 0:
        raise ValueError(f"无法解析时长: {s!r}")
    return total


def fmt_duration(sec: int) -> str:
    sec = int(sec)
    if sec % 86400 == 0:
        return f"{sec // 86400}d"
    if sec % 3600 == 0:
        return f"{sec // 3600}h"
    if sec % 60 == 0:
        return f"{sec // 60}m"
    return f"{sec}s"


def fmt_time(ts: float | None) -> str:
    if not ts:
        return "-"
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def safe_text(s: str | None, limit: int = 200) -> str:
    """去掉控制字符，防止 Agent 提交的文本在管理员终端里注入转义序列。"""
    if not s:
        return ""
    s = "".join(ch if ch.isprintable() else "?" for ch in str(s))
    return s[:limit]


def _cfg_str(cfg: dict, key: str) -> str:
    v = cfg[key]
    if not isinstance(v, str):
        die(f"配置 {key} 必须是字符串")
    return v


def _cfg_list(cfg: dict, key: str, lower: bool = False) -> list[str]:
    v = cfg[key]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        die(f"配置 {key} 必须是字符串列表")
    items = [x.strip() for x in v if x.strip()]
    return [x.lower() for x in items] if lower else items


def _cfg_duration(cfg: dict, key: str) -> int:
    v = cfg[key]
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        die(f"配置 {key} 必须是时长字符串（如 2h）或整数秒")
    try:
        return parse_duration(v)
    except ValueError as e:
        die(f"配置 {key}: {e}")


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        die(f"未找到配置 {CONFIG_PATH}，请先运行: agentca init")
    with open(CONFIG_PATH, "rb") as f:
        cfg = tomllib.load(f)
    cfg.setdefault("listen", "127.0.0.1:8740")
    cfg.setdefault("api_token", "")
    cfg.setdefault("default_ttl", "2h")
    cfg.setdefault("max_ttl", "8h")
    cfg.setdefault("max_targets", 10)
    cfg.setdefault("pending_timeout", "15m")
    cfg.setdefault("cert_options", ["clear", "permit-pty"])
    cfg.setdefault("source_address", "")
    cfg.setdefault("trusted_proxies", [])
    cfg.setdefault("hosts", [])
    cfg.setdefault("groups", [])
    cfg.setdefault("server_register_token", "")
    cfg.setdefault("server_url", "")
    cfg.setdefault("notify_command", [])
    cfg.setdefault("approval_backend", "")
    cfg.setdefault("ntfy_public", False)
    cfg.setdefault("approval_secret", "")
    cfg.setdefault("ntfy_server", "https://ntfy.sh")
    cfg.setdefault("ntfy_request_topic", "")
    cfg.setdefault("ntfy_approval_topic", "")
    cfg.setdefault("ntfy_signer_token", "")
    cfg.setdefault("ntfy_phone_write_token", "")
    cfg.setdefault("krl_path", "revoked.krl")
    cfg.setdefault("tls_cert", "")
    cfg.setdefault("tls_key", "")

    _cfg_str(cfg, "listen")
    _cfg_str(cfg, "api_token")
    _cfg_str(cfg, "source_address")
    _cfg_str(cfg, "krl_path")
    _cfg_str(cfg, "tls_cert")
    _cfg_str(cfg, "tls_key")
    _cfg_str(cfg, "server_register_token")
    _cfg_str(cfg, "server_url")
    cfg["server_url"] = cfg["server_url"].strip().rstrip("/")
    if cfg["server_url"] and not re.fullmatch(r"https?://[^\s,;]+", cfg["server_url"]):
        die("配置 server_url 必须是 http:// 或 https:// URL")
    for key in ("approval_backend", "approval_secret", "ntfy_server", "ntfy_request_topic",
                "ntfy_approval_topic", "ntfy_signer_token", "ntfy_phone_write_token"):
        _cfg_str(cfg, key)
    cfg["cert_options"] = _cfg_list(cfg, "cert_options")
    cfg["notify_command"] = _cfg_list(cfg, "notify_command")
    cfg["trusted_proxies"] = _cfg_list(cfg, "trusted_proxies")
    cfg["hosts"] = _cfg_list(cfg, "hosts", lower=True)
    cfg["groups"] = _cfg_list(cfg, "groups", lower=True)
    trusted_networks = []
    for part in cfg["trusted_proxies"]:
        try:
            trusted_networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError as e:
            die(f"配置 trusted_proxies: {e}")
    cfg["_trusted_proxies"] = trusted_networks

    max_targets = cfg["max_targets"]
    if isinstance(max_targets, bool) or not isinstance(max_targets, int) or max_targets < 1:
        die("配置 max_targets 必须是大于 0 的整数")
    cfg["_default_ttl"] = _cfg_duration(cfg, "default_ttl")
    cfg["_max_ttl"] = _cfg_duration(cfg, "max_ttl")
    cfg["_pending_timeout"] = _cfg_duration(cfg, "pending_timeout")

    cfg["approval_backend"] = cfg["approval_backend"].strip().lower()
    if not isinstance(cfg["ntfy_public"], bool):
        die("配置 ntfy_public 必须是 true 或 false")
    if cfg["approval_backend"] not in ("", "ntfy"):
        die("配置 approval_backend 只支持 \"\" 或 \"ntfy\"")
    if cfg["approval_backend"] == "ntfy":
        if len(cfg["approval_secret"]) < 16:
            die("配置 approval_secret 太短（至少 16 字符），可用 python -c 'import secrets;print(secrets.token_urlsafe(32))' 生成")
        cfg["ntfy_server"] = cfg["ntfy_server"].strip().rstrip("/")
        if not re.fullmatch(r"https?://[^\s,;]+", cfg["ntfy_server"]):
            die("配置 ntfy_server 必须是 http:// 或 https:// URL")
        for key in ("ntfy_request_topic", "ntfy_approval_topic"):
            if not NTFY_TOPIC_RE.fullmatch(cfg[key]):
                die(f"配置 {key} 不合法（1-64 位字母/数字/_/-）")
        if cfg["ntfy_request_topic"] == cfg["ntfy_approval_topic"]:
            die("ntfy_request_topic 和 ntfy_approval_topic 必须不同")
        for key in ("ntfy_signer_token", "ntfy_phone_write_token"):
            if not cfg[key]:
                if cfg["ntfy_public"]:
                    continue
                die(f"配置 {key} 不能为空，且不能包含空白/逗号/分号")
            if not NTFY_TOKEN_RE.fullmatch(cfg[key]):
                die(f"配置 {key} 不能包含空白/逗号/分号")
        if cfg["ntfy_public"]:
            if not cfg["ntfy_server"].startswith("https://"):
                die("公共 ntfy 必须使用 https://")
            for key in ("ntfy_request_topic", "ntfy_approval_topic"):
                if len(cfg[key]) < 22:
                    die(f"公共 ntfy 的 {key} 至少需要 22 位随机字符")

    if cfg["server_register_token"] and not NTFY_TOKEN_RE.fullmatch(
            cfg["server_register_token"]):
        die("配置 server_register_token 不能包含空白/逗号/分号")
    if not cfg["krl_path"].strip():
        die("配置 krl_path 不能为空")
    krl = Path(cfg["krl_path"]).expanduser()
    cfg["_krl"] = krl if krl.is_absolute() else HOME / krl
    if cfg["source_address"]:
        try:
            parts = [part.strip() for part in cfg["source_address"].split(",")
                     if part.strip()]
            for part in parts:
                ipaddress.ip_network(part, strict=False)
        except ValueError as e:
            die(f"配置 source_address: {e}")
        cfg["source_address"] = ",".join(parts)
    return cfg


def audit(event: str, **fields) -> None:
    rec = {"ts": time.time(), "time": fmt_time(time.time()), "event": event, **fields}
    with open(AUDIT_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,  -- 同时作为证书序列号
    token        TEXT UNIQUE NOT NULL,               -- 给 Agent 轮询用的随机 ID
    created      REAL NOT NULL,
    client_ip    TEXT,
    session      TEXT NOT NULL,
    user         TEXT,
    agent        TEXT,
    reason       TEXT,
    principals   TEXT NOT NULL,                      -- JSON 列表
    ttl          INTEGER NOT NULL,
    pubkey       TEXT NOT NULL,
    fingerprint  TEXT NOT NULL,
    status       TEXT NOT NULL,                      -- pending/approved/denied/expired
    note         TEXT,
    approval_nonce   TEXT,                           -- 手机审批用的一次性 nonce
    approval_expires REAL,
    decided_at   REAL,
    decided_by   TEXT,                               -- manual / grant:<id>
    deny_reason  TEXT,
    key_id       TEXT,
    valid_after  REAL,
    valid_before REAL,
    cert         TEXT,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_req_status  ON requests(status);
CREATE INDEX IF NOT EXISTS idx_req_session ON requests(session);
CREATE TABLE IF NOT EXISTS grants (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash  TEXT UNIQUE NOT NULL,
    session     TEXT NOT NULL,
    user        TEXT,
    principals  TEXT NOT NULL,
    max_ttl     INTEGER NOT NULL,
    created     REAL NOT NULL,
    expires     REAL NOT NULL,
    max_uses    INTEGER,                             -- NULL 表示不限次数
    uses        INTEGER NOT NULL DEFAULT 0,
    revoked     INTEGER NOT NULL DEFAULT 0,
    note        TEXT
);
CREATE TABLE IF NOT EXISTS servers (
    name        TEXT PRIMARY KEY,
    groups      TEXT NOT NULL DEFAULT '[]',
    users       TEXT NOT NULL DEFAULT '[]',
    created     REAL NOT NULL,
    last_seen   REAL NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS blocked_sessions (
    session     TEXT PRIMARY KEY,
    created     REAL NOT NULL,
    reason      TEXT
);
CREATE TABLE IF NOT EXISTS client_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT UNIQUE NOT NULL,
    token_hash  TEXT UNIQUE NOT NULL,
    created     REAL NOT NULL,
    last_seen   REAL,
    disabled    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS server_invites (
    name        TEXT PRIMARY KEY,
    token_hash  TEXT UNIQUE NOT NULL,
    created     REAL NOT NULL,
    expires     REAL NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS host_certs (
    serial      INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    created     REAL NOT NULL,
    valid_before REAL NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    cert        TEXT NOT NULL,
    pubkey      TEXT
);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(requests)")}
    if "approval_nonce" not in cols:
        conn.execute("ALTER TABLE requests ADD COLUMN approval_nonce TEXT")
    if "approval_expires" not in cols:
        conn.execute("ALTER TABLE requests ADD COLUMN approval_expires REAL")
    if "user" not in cols:
        conn.execute("ALTER TABLE requests ADD COLUMN user TEXT")
    if "agent" not in cols:
        conn.execute("ALTER TABLE requests ADD COLUMN agent TEXT")
    grant_cols = {r[1] for r in conn.execute("PRAGMA table_info(grants)")}
    if "user" not in grant_cols:
        conn.execute("ALTER TABLE grants ADD COLUMN user TEXT")
    host_cols = {r[1] for r in conn.execute("PRAGMA table_info(host_certs)")}
    if "pubkey" not in host_cols:
        conn.execute("ALTER TABLE host_certs ADD COLUMN pubkey TEXT")


def expire_stale(conn: sqlite3.Connection, cfg: dict) -> None:
    conn.execute(
        "UPDATE requests SET status='expired', decided_at=? "
        "WHERE status='pending' AND created < ?",
        (time.time(), time.time() - cfg["_pending_timeout"]),
    )


def build_principals(hosts: list[str], groups: list[str], user: str, cfg: dict) -> list[str]:
    hosts = [h.strip().lower() for h in hosts if h and h.strip()]
    groups = [g.strip().lower() for g in groups if g and g.strip()]
    if not user or not USER_RE.fullmatch(user):
        raise ValueError("user 不合法")
    for n in hosts + groups:
        if not NAME_RE.match(n):
            raise ValueError(f"名称不合法: {n!r}（只允许小写字母、数字、点和连字符）")
    if cfg["hosts"]:
        bad = [h for h in hosts if h not in cfg["hosts"]]
        if bad:
            raise ValueError(f"不在服务器清单中的主机: {', '.join(bad)}")
    if cfg["groups"]:
        bad = [g for g in groups if g not in cfg["groups"]]
        if bad:
            raise ValueError(f"不在服务器清单中的分组: {', '.join(bad)}")
    principals = sorted({f"host-{h}:{user}" for h in hosts} |
                        {f"group-{g}:{user}" for g in groups})
    if not principals:
        raise ValueError("至少需要指定一个 host 或 group")
    if len(principals) > cfg["max_targets"]:
        raise ValueError(f"目标过多（{len(principals)} > {cfg['max_targets']}）")
    return principals


def check_pubkey(pubkey: str) -> tuple[str, str]:
    """校验公钥，返回 (规范化的公钥行, 指纹)"""
    if not isinstance(pubkey, str):
        raise ValueError("pubkey 必须是字符串")
    pubkey = pubkey.strip()
    if "\n" in pubkey or "\r" in pubkey or len(pubkey) > 8192:
        raise ValueError("pubkey 必须是单行公钥")
    parts = pubkey.split()
    if len(parts) < 2 or parts[0] not in ALLOWED_KEY_TYPES:
        raise ValueError("不支持的公钥类型（建议 ssh-ed25519）")
    line = f"{parts[0]} {parts[1]}"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "k.pub"
        p.write_text(line + "\n")
        r = subprocess.run(["ssh-keygen", "-l", "-f", str(p)], capture_output=True, text=True)
    if r.returncode != 0:
        raise ValueError("公钥无法解析")
    bits_fp = r.stdout.split()
    if parts[0] == "ssh-rsa" and int(bits_fp[0]) < 3072:
        raise ValueError("RSA 公钥至少 3072 位")
    return line, bits_fp[1]


def sign(conn: sqlite3.Connection, cfg: dict, row: sqlite3.Row, ttl: int, decided_by: str) -> None:
    """用 CA 私钥签发证书并写入台账。调用方负责确认 row 处于 pending 状态。"""
    serial = row["id"]
    if not row["user"]:
        raise RuntimeError("旧申请缺少 Unix 用户，拒绝签发")
    agent = row["agent"] or "unknown"
    key_id = f"agent:{agent}:{row['user']}:{row['session']}:#{serial}"
    principals = json.loads(row["principals"])
    opts: list[str] = []
    for o in cfg["cert_options"]:
        opts += ["-O", o]
    if cfg["source_address"]:
        opts += ["-O", f"source-address={cfg['source_address']}"]
    with tempfile.TemporaryDirectory() as td:
        pub = Path(td) / "k.pub"
        pub.write_text(row["pubkey"] + f" {key_id}\n")
        now = time.time()
        cmd = [
            "ssh-keygen", "-q", "-s", str(CA_KEY),
            "-I", key_id,
            "-n", ",".join(principals),
            "-V", f"-5m:+{ttl}s",
            "-z", str(serial),
            *opts,
            str(pub),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"ssh-keygen 签发失败: {r.stderr.strip()}")
        cert = (Path(td) / "k-cert.pub").read_text().strip()
    cur = conn.execute(
        "UPDATE requests SET status='approved', decided_at=?, decided_by=?, ttl=?, key_id=?, "
        "valid_after=?, valid_before=?, cert=? WHERE id=? AND status='pending'",
        (now, decided_by, ttl, key_id, now - 300, now + ttl, cert, serial),
    )
    if cur.rowcount != 1:
        raise RuntimeError(f"申请 #{serial} 已不是待审批状态")
    audit("approved", serial=serial, session=row["session"], principals=principals,
          ttl=ttl, key_id=key_id, fingerprint=row["fingerprint"], by=decided_by)


def notify(cfg: dict, msg: str) -> None:
    cmd = cfg.get("notify_command") or []
    if not cmd:
        return
    try:
        subprocess.Popen([*cmd, msg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def hash_token(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def match_grant(conn, cfg, session: str, principals: list[str], ttl: int, grant_token: str):
    """返回 (grant_row 或 None, 未匹配原因)"""
    g = conn.execute("SELECT * FROM grants WHERE token_hash=?", (hash_token(grant_token),)).fetchone()
    if not g:
        return None, "预授权令牌无效"
    if g["revoked"]:
        return None, "预授权已被作废"
    if g["expires"] < time.time():
        return None, "预授权已过期"
    if g["max_uses"] is not None and g["uses"] >= g["max_uses"]:
        return None, "预授权使用次数已用完"
    if g["session"] != session:
        return None, "预授权不属于这个 session"
    allowed = set(json.loads(g["principals"]))
    extra = [p for p in principals if p not in allowed]
    if extra:
        return None, f"申请范围超出预授权: {', '.join(extra)}"
    if ttl > g["max_ttl"]:
        return None, f"有效期超出预授权上限 {fmt_duration(g['max_ttl'])}"
    return g, ""


# --------------------------------------------------------------------------- #
# HTTP 服务
# --------------------------------------------------------------------------- #

class Handler(BaseHTTPRequestHandler):
    server_version = f"agentca/{VERSION}"
    timeout = 20
    cfg: dict = {}
    lock = threading.Lock()

    def _client_ip(self) -> str:
        peer_s = self.client_address[0]
        try:
            peer = ipaddress.ip_address(peer_s)
        except ValueError:
            return peer_s
        if peer.version == 6 and peer.ipv4_mapped:
            peer = peer.ipv4_mapped
        trusted = self.cfg.get("_trusted_proxies", [])
        if not any(peer in net for net in trusted):
            return peer_s
        headers = getattr(self, "headers", None)
        xff = headers.get("X-Forwarded-For", "") if headers else ""
        for part in reversed(xff.split(",")):
            part = part.strip()
            if not part:
                continue
            try:
                ip = ipaddress.ip_address(part)
            except ValueError:
                continue
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if not any(ip in net for net in trusted):
                return str(ip)
        return peer_s

    def log_message(self, fmt, *args):  # 简洁的访问日志
        msg = fmt % args
        # 轮询令牌是取证书的凭据，不要写进日志
        msg = re.sub(r"(/v1/requests/)[A-Za-z0-9_-]{20,64}", r"\1<redacted>", msg)
        sys.stderr.write(f"[{fmt_time(time.time())}] {self._client_ip()} {msg}\n")

    def _send(self, code: int, obj: dict) -> None:
        self._send_text(code, json.dumps(obj, ensure_ascii=False),
                        "application/json; charset=utf-8", "no-store")

    def _send_text(self, code: int, text: str, content_type: str,
                   cache: str = "no-store") -> None:
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(body)

    def _auth_name(self) -> str | None:
        """返回调用方名称：legacy / 客户端 token 名 / local；失败返回 None。"""
        got = self.headers.get("Authorization", "")
        tok = self.cfg.get("api_token") or ""
        if tok and hmac.compare_digest(got.encode(), f"Bearer {tok}".encode()):
            return "legacy"
        conn = db()
        try:
            ensure_schema(conn)
            # 一旦启用过 per-agent token，即使全部撤销也保持认证开启；
            # 否则撤销最后一个 token 会重新打开未认证入口。
            total_tokens = conn.execute(
                "SELECT COUNT(*) FROM client_tokens").fetchone()[0]
            if not got:
                return "local" if not tok and total_tokens == 0 else None
            if not got.startswith("Bearer "):
                return None
            raw = got[7:]
            row = conn.execute(
                "SELECT name FROM client_tokens WHERE token_hash=? AND disabled=0",
                (hash_token(raw),)).fetchone()
            if not row:
                return None
            conn.execute("UPDATE client_tokens SET last_seen=? WHERE name=?",
                         (time.time(), row["name"]))
            return row["name"]
        finally:
            conn.close()

    def _authorized(self) -> bool:
        return self._auth_name() is not None

    def _register_authorized(self) -> bool:
        tok = self.cfg.get("server_register_token") or ""
        if not tok:
            return False
        got = self.headers.get("Authorization", "")
        return hmac.compare_digest(got.encode(), f"Bearer {tok}".encode())

    def do_GET(self):
        if self.path == "/v1/health":
            return self._send(200, {"ok": True, "version": VERSION})
        if self.path == "/v1/ca":
            try:
                key = CA_PUB.read_text(encoding="utf-8").strip()
            except OSError as e:
                sys.stderr.write(f"读取 CA 公钥失败: {e}\n")
                return self._send(500, {"error": "CA 公钥不可用"})
            if not key:
                return self._send(500, {"error": "CA 公钥为空"})
            return self._send_text(200, key + "\n", "text/plain; charset=utf-8",
                                   "public, max-age=60")
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/v1/servers":
            conn = db()
            try:
                ensure_schema(conn)
                rows = server_list(conn)
            finally:
                conn.close()
            return self._send(200, {"servers": rows})
        m = re.fullmatch(r"/v1/requests/([A-Za-z0-9_-]{20,64})", self.path)
        if not m:
            return self._send(404, {"error": "not found"})
        conn = db()
        try:
            expire_stale(conn, self.cfg)
            row = conn.execute("SELECT * FROM requests WHERE token=?", (m.group(1),)).fetchone()
        finally:
            conn.close()
        if not row:
            return self._send(404, {"error": "not found"})
        return self._send(200, request_view(row))

    def do_POST(self):
        if self.path == "/v1/servers/register":
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_BODY:
                return self._send(413, {"error": "请求体为空或过大"})
            try:
                data = json.loads(self.rfile.read(n))
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "请求体必须是 JSON 对象"})
            conn = db()
            try:
                ensure_schema(conn)
                name = _server_name(data.get("name"))
                got = self.headers.get("Authorization", "")
                shared = self.cfg.get("server_register_token") or ""
                allow_update = False
                if shared and hmac.compare_digest(got.encode(), f"Bearer {shared}".encode()):
                    pass
                elif got.startswith("Bearer "):
                    conn.execute("BEGIN IMMEDIATE")
                    cur = conn.execute(
                        "UPDATE server_invites SET used=1 "
                        "WHERE token_hash=? AND name=? AND used=0 AND expires>?",
                        (hash_token(got[7:]), name, time.time()),
                    )
                    if cur.rowcount != 1:
                        conn.execute("ROLLBACK")
                        return self._send(401, {"error": "注册令牌无效或已过期"})
                    allow_update = True
                else:
                    return self._send(401, {"error": "unauthorized"})
                out = register_server(conn, self.cfg, data, allow_update=allow_update)
                if conn.in_transaction:
                    conn.execute("COMMIT")
            except ValueError as e:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                return self._send(400, {"error": str(e)})
            except sqlite3.Error as e:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                sys.stderr.write(f"服务器登记失败: {e}\n")
                return self._send(500, {"error": "服务器内部错误"})
            finally:
                conn.close()
            return self._send(200, {"ok": True, **out})
        if self.path != "/v1/requests":
            return self._send(404, {"error": "not found"})
        agent = self._auth_name()
        if not agent:
            return self._send(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"error": "请求体为空或过大"})
        try:
            data = json.loads(self.rfile.read(n))
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "请求体必须是 JSON 对象"})
        cfg = self.cfg
        try:
            session = str(data.get("session", ""))
            if not SESSION_RE.fullmatch(session):
                raise ValueError("session 不合法（字母数字开头，可含 . _ : @ -，最长 64）")
            hosts = data.get("hosts") or []
            groups = data.get("groups") or []
            user = data.get("user")
            if not isinstance(hosts, list) or not isinstance(groups, list):
                raise ValueError("hosts/groups 必须是列表")
            if not isinstance(user, str) or not USER_RE.fullmatch(user):
                raise ValueError("user 必须是一个合法的 Unix 用户名")
            principals = build_principals(
                [str(h) for h in hosts], [str(g) for g in groups], user, cfg)
            raw_ttl = data.get("ttl")
            if raw_ttl is not None and (isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (str, int))):
                raise ValueError("ttl 必须是时长字符串（如 30m、2h）")
            ttl_explicit = bool(raw_ttl)
            ttl = parse_duration(raw_ttl or cfg["default_ttl"])
            if ttl > cfg["_max_ttl"]:
                raise ValueError(f"有效期超过上限 {cfg['max_ttl']}")
            if ttl < 60:
                raise ValueError("有效期至少 1 分钟")
            pubkey, fp = check_pubkey(data.get("pubkey"))
            reason = safe_text(data.get("reason"), 200)
            grant_token = data.get("grant_token") or ""
            if not isinstance(grant_token, str):
                raise ValueError("grant_token 必须是字符串")
        except (ValueError, TypeError) as e:
            return self._send(400, {"error": str(e)})

        token = secrets.token_urlsafe(24)
        now = time.time()
        with self.lock:
            conn = db()
            try:
                ensure_schema(conn)
                if conn.execute("SELECT 1 FROM blocked_sessions WHERE session=?",
                                (session,)).fetchone():
                    conn.close()
                    return self._send(403, {"error": "session 已被吊销，请使用新 session"})
                conn.execute("BEGIN IMMEDIATE")
                expire_stale(conn, cfg)
                pending = conn.execute(
                    "SELECT COUNT(*) FROM requests WHERE status='pending'").fetchone()[0]
                if pending >= MAX_PENDING:
                    conn.execute("ROLLBACK")
                    return self._send(429, {"error": "待审批申请过多，请稍后再试"})
                pending_session = conn.execute(
                    "SELECT COUNT(*) FROM requests WHERE status='pending' AND session=?",
                    (session,)).fetchone()[0]
                if pending_session >= MAX_PENDING_PER_SESSION:
                    conn.execute("ROLLBACK")
                    return self._send(429, {"error": "该 session 待审批申请过多，请等待或使用新 session"})
                if agent not in ("legacy", "local"):
                    pending_agent = conn.execute(
                        "SELECT COUNT(*) FROM requests WHERE status='pending' AND agent=?",
                        (agent,)).fetchone()[0]
                    if pending_agent >= MAX_PENDING_PER_AGENT:
                        conn.execute("ROLLBACK")
                        return self._send(429, {"error": "该 Agent 待审批申请过多，请稍后再试"})
                grant, note = (None, "")
                if grant_token:
                    if not ttl_explicit:
                        # 未指定有效期时，按预授权上限自动收紧
                        g0 = conn.execute("SELECT max_ttl FROM grants WHERE token_hash=?",
                                          (hash_token(grant_token),)).fetchone()
                        if g0:
                            ttl = min(ttl, g0["max_ttl"])
                    grant, note = match_grant(conn, cfg, session, principals, ttl, grant_token)
                approval_nonce = (secrets.token_urlsafe(16)
                                  if cfg["approval_backend"] == "ntfy" else None)
                approval_expires = (now + cfg["_pending_timeout"]
                                    if approval_nonce else None)
                client_ip = self._client_ip()
                cur = conn.execute(
                    "INSERT INTO requests (token, created, client_ip, session, user, agent, reason, principals, ttl, "
                    "pubkey, fingerprint, status, note, approval_nonce, approval_expires) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?, 'pending', ?, ?, ?)",
                    (token, now, client_ip, session, user, agent, reason, json.dumps(principals),
                     ttl, pubkey, fp, note or None, approval_nonce, approval_expires),
                )
                rid = cur.lastrowid
                audit("requested", serial=rid, session=session, user=user, agent=agent,
                      principals=principals, ttl=ttl,
                      fingerprint=fp, client_ip=client_ip, reason=reason,
                      grant_note=note or None)
                row = conn.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                if grant:
                    conn.execute("UPDATE grants SET uses = uses + 1 WHERE id=?", (grant["id"],))
                    sign(conn, cfg, row, ttl, f"grant:{grant['id']}")
                    row = conn.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                conn.execute("COMMIT")
            except Exception as e:  # noqa: BLE001
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                sys.stderr.write(f"处理申请出错: {e}\n")
                return self._send(500, {"error": "服务器内部错误"})
            finally:
                conn.close()

        if row["status"] == "pending":
            msg = (f"#{rid} {safe_text(session, 64)} 申请 {', '.join(principals)} "
                   f"{fmt_duration(ttl)}" + (f"（{note}）" if note else ""))
            sys.stderr.write(f"[{fmt_time(now)}] 新申请待审批 {msg}\n")
            notify(cfg, "新的 SSH 证书申请 " + msg)
            if cfg["approval_backend"] == "ntfy":
                try:
                    notify_ntfy(cfg, row)
                except Exception as e:  # noqa: BLE001
                    sys.stderr.write(f"手机审批通知发送失败: {e}\n")
        view = request_view(row)
        view["request_id"] = token
        return self._send(201, view)


def request_view(row: sqlite3.Row) -> dict:
    v = {
        "serial": row["id"],
        "status": row["status"],
        "session": row["session"],
        "user": row["user"] or "",
        "agent": row["agent"] or "",
        "principals": json.loads(row["principals"]),
        "ttl": row["ttl"],
        "created": row["created"],
    }
    if row["note"]:
        v["note"] = row["note"]
    if row["status"] == "approved":
        v.update(cert=row["cert"], key_id=row["key_id"], valid_before=row["valid_before"],
                 approved_by=row["decided_by"])
    if row["status"] == "denied":
        v["deny_reason"] = row["deny_reason"] or ""
    try:
        v["ca_pubkey"] = CA_PUB.read_text().strip()
    except OSError:
        pass
    try:
        v["host_ca_pubkey"] = HOST_CA_PUB.read_text().strip()
    except OSError:
        pass
    try:
        conn = db()
        try:
            keys = []
            for r in conn.execute("SELECT pubkey FROM host_certs WHERE revoked=1"):
                key = (r["pubkey"] or "").strip()
                if key and "\n" not in key:
                    keys.append(key)
            v["revoked_host_keys"] = keys
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return v


def _server_name(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("server name 必须是字符串")
    name = raw.strip().lower()
    if not NAME_RE.fullmatch(name):
        raise ValueError("server name 不合法")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("servers 清单只存名字，不存 IP 地址")


def _server_user(raw) -> str:
    if not isinstance(raw, str):
        raise ValueError("servers users 必须是字符串列表")
    user = raw.strip()
    if not USER_RE.fullmatch(user):
        raise ValueError(f"服务器用户不合法: {raw!r}")
    return user


def register_server(conn: sqlite3.Connection, cfg: dict, data: dict,
                    allow_update: bool = False) -> dict:
    if not isinstance(data, dict):
        raise ValueError("请求体必须是 JSON 对象")
    name = _server_name(data.get("name"))
    groups = data.get("groups") or []
    users = data.get("users") or []
    if not isinstance(groups, list) or not isinstance(users, list):
        raise ValueError("groups/users 必须是列表")
    norm_groups = []
    for g in groups:
        if not isinstance(g, str) or not NAME_RE.fullmatch(g.strip().lower()):
            raise ValueError(f"服务器分组不合法: {g!r}")
        norm_groups.append(g.strip().lower())
    norm_users = [_server_user(u) for u in users]
    if not norm_users:
        raise ValueError("servers 至少需要一个用户")
    if len(set(norm_groups)) > 50 or len(set(norm_users)) > 50:
        raise ValueError("groups/users 数量过多")
    groups = sorted(set(norm_groups))
    users = sorted(set(norm_users))
    now = time.time()
    if allow_update:
        # A one-time invite is admin-issued and name-bound, so it may correct policy.
        conflict = ("ON CONFLICT(name) DO UPDATE SET groups=excluded.groups, "
                    "users=excluded.users, last_seen=excluded.last_seen, enabled=1")
    else:
        # A shared registration token may refresh liveness, but must not silently
        # rewrite groups/users. An admin removes the row before re-registering.
        conflict = "ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen"
    conn.execute(
        "INSERT INTO servers (name, groups, users, created, last_seen, enabled) "
        "VALUES (?, ?, ?, ?, ?, 1) " + conflict,
        (name, json.dumps(groups), json.dumps(users), now, now),
    )
    row = conn.execute("SELECT name, groups, users, last_seen FROM servers WHERE name=?",
                       (name,)).fetchone()
    stored_groups = json.loads(row["groups"])
    stored_users = json.loads(row["users"])
    audit("server_registered", name=name, groups=stored_groups, users=stored_users)
    return {"name": row["name"], "groups": stored_groups, "users": stored_users,
            "last_seen": row["last_seen"]}


def make_setup_script(server: str, token: str, setup_text: str, ca_pub: str,
                       server_name: str | None = None) -> str:
    if not server:
        raise ValueError("server URL 不能为空")
    if not token:
        raise ValueError("server_register_token 不能为空")
    if not ca_pub.strip():
        raise ValueError("CA 公钥为空")
    if server_name and not NAME_RE.fullmatch(server_name):
        raise ValueError("server name 不合法")
    if "AGENTCA_SERVER_SETUP_EOF" in setup_text:
        raise ValueError("server-setup.sh 包含保留分隔符，无法生成脚本")
    body = setup_text.rstrip("\n") + "\n"
    return (
        "#!/usr/bin/env bash\n"
        "# Generated by agentca. Contains a one-time registration token; keep it private.\n"
        "set -euo pipefail\n"
        "[[ \"${EUID}\" -eq 0 ]] || { echo \"请用 root 执行\" >&2; exit 1; }\n"
        f"SERVER={shlex.quote(server)}\n"
        f"CA_PUB={shlex.quote(ca_pub.strip())}\n"
        f"SERVER_NAME={shlex.quote(server_name or '')}\n"
        f"export AGENTCA_REGISTER_TOKEN={shlex.quote(token)}\n"
        "WORK=\"$(mktemp)\"\n"
        "trap 'rm -f \"$WORK\"' EXIT\n"
        "cat > \"$WORK\" <<'AGENTCA_SERVER_SETUP_EOF'\n"
        f"{body}"
        "AGENTCA_SERVER_SETUP_EOF\n"
        "set -- --server \"$SERVER\" --ca-pubkey \"$CA_PUB\" \"$@\"\n"
        "if [[ -n \"$SERVER_NAME\" ]]; then set -- \"$@\" --name \"$SERVER_NAME\"; fi\n"
        "bash \"$WORK\" \"$@\"\n"
    )


def server_list(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT name, groups, users, created, last_seen, enabled "
        "FROM servers ORDER BY name").fetchall()
    return [{
        "name": r["name"],
        "groups": json.loads(r["groups"]),
        "users": json.loads(r["users"]),
        "created": r["created"],
        "last_seen": r["last_seen"],
        "enabled": bool(r["enabled"]),
    } for r in rows]


class AgentcaHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    ssl_ctx = None

    def process_request_thread(self, request, client_address):
        if self.ssl_ctx is not None:
            try:
                request.settimeout(20)
                request = self.ssl_ctx.wrap_socket(request, server_side=True)
            except Exception:
                self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)


def cmd_serve(args) -> None:
    cfg = load_config()
    conn = db()
    try:
        ensure_schema(conn)
    finally:
        conn.close()
    host, _, port = cfg["listen"].rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    Handler.cfg = cfg
    server_cls = AgentcaHTTPServer
    if ":" in host:
        class AgentcaHTTPServerV6(AgentcaHTTPServer):
            address_family = socket.AF_INET6
        server_cls = AgentcaHTTPServerV6
    srv = server_cls((host, int(port)), Handler)
    if cfg["approval_backend"] == "ntfy":
        threading.Thread(target=ntfy_approval_loop, args=(cfg,), daemon=True,
                         name="agentca-ntfy").start()
    scheme = "http"
    if cfg["tls_cert"]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"] or None)
        srv.ssl_ctx = ctx
        scheme = "https"
    if host not in ("127.0.0.1", "::1", "localhost") and scheme == "http":
        sys.stderr.write("警告: 正在非本机地址上使用明文 HTTP，建议配置 TLS 或改用 SSH 隧道。\n")
    if not cfg["api_token"] and host not in ("127.0.0.1", "::1", "localhost"):
        sys.stderr.write("警告: 未设置 api_token，任何能访问该端口的人都可以提交申请。\n")
    sys.stderr.write(f"agentca {VERSION} 监听 {scheme}://{host}:{port}  (AGENTCA_HOME={HOME})\n")
    if cfg["approval_backend"] == "ntfy":
        sys.stderr.write("审批通道: ntfy 手机审批（同时保留 agentca watch）\n")
    else:
        sys.stderr.write("在另一个终端运行 `agentca watch` 进行审批。\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


# --------------------------------------------------------------------------- #
# 管理命令
# --------------------------------------------------------------------------- #

def cmd_init(args) -> None:
    os.umask(0o077)
    HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(HOME, 0o700)
    if shutil.which("ssh-keygen") is None:
        die("未找到 ssh-keygen，请先安装 OpenSSH 客户端")
    if CA_KEY.exists():
        print(f"CA 密钥已存在: {CA_KEY}（保持不变）")
    else:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", args.comment,
                        "-f", str(CA_KEY)], check=True)
        print(f"已生成 CA 密钥: {CA_KEY}")
    if HOST_CA_KEY.exists():
        print(f"主机 CA 密钥已存在: {HOST_CA_KEY}（保持不变）")
    else:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                        args.comment + "-host", "-f", str(HOST_CA_KEY)], check=True)
        print(f"已生成主机 CA 密钥: {HOST_CA_KEY}")
    if not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(DEFAULT_CONFIG.format(
            api_token=secrets.token_urlsafe(24),
            approval_secret=secrets.token_urlsafe(32),
            server_register_token=secrets.token_urlsafe(24),
        ))
        print(f"已写入配置: {CONFIG_PATH}")
    conn = db()
    conn.execute("PRAGMA journal_mode = WAL")
    ensure_schema(conn)
    conn.close()
    cfg = load_config()
    if not cfg["_krl"].exists():
        rebuild_krl(cfg)
    print(f"台账数据库: {DB_PATH}")
    print()
    print("CA 公钥（下发到每台服务器）:")
    print(CA_PUB.read_text().strip())
    print()
    print(f"兼容 API 令牌（旧客户端；新 Agent 请用 agentca tokens --create）: {cfg['api_token'] or '(未设置)'}")
    print(f"共享服务器注册令牌（兼容；推荐 agentca servers --script --name）: {cfg['server_register_token'] or '(未设置)'}")


def cmd_ca_pubkey(args) -> None:
    path = HOST_CA_PUB if getattr(args, "host", False) else CA_PUB
    if getattr(args, "fingerprint", False):
        r = subprocess.run(["ssh-keygen", "-lf", str(path)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            die("无法计算 CA 指纹: " + (r.stderr or "").strip())
        parts = r.stdout.split()
        if len(parts) < 2:
            die("无法解析 CA 指纹")
        print(parts[1])
        return
    try:
        print(path.read_text().strip())
    except OSError as e:
        die(f"读取 {path} 失败: {e}")


def normalize_host_principal(name: str) -> str:
    name = name.strip().lower()
    if NAME_RE.fullmatch(name):
        return name
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        raise ValueError(f"主机名/IP 不合法: {name!r}") from None


def cmd_host_cert(args) -> None:
    load_config()
    if not HOST_CA_KEY.exists():
        die("主机 CA 不存在，请先运行 agentca init")
    try:
        names = list(dict.fromkeys(normalize_host_principal(n) for n in args.name))
        ttl = parse_duration(args.ttl)
    except ValueError as e:
        die(str(e))
    if ttl > HOST_CERT_MAX_TTL:
        die(f"主机证书最长 {fmt_duration(HOST_CERT_MAX_TTL)}")
    if args.pubkey_file:
        try:
            raw = Path(args.pubkey_file).read_text(encoding="utf-8")
        except OSError as e:
            die(f"读取公钥失败: {e}")
    else:
        raw = args.pubkey
    try:
        line, fp = check_pubkey(raw)
    except ValueError as e:
        die(str(e))

    now = time.time()
    conn = db()
    ensure_schema(conn)
    cur = conn.execute(
        "INSERT INTO host_certs (name, fingerprint, key_id, created, valid_before, cert, pubkey) "
        "VALUES (?, ?, '', ?, ?, '', ?)",
        (", ".join(names), fp, now, now + ttl, line),
    )
    serial = cur.lastrowid
    key_id = f"host:{names[0]}:#{serial}"
    try:
        with tempfile.TemporaryDirectory() as td:
            pub = Path(td) / "host.pub"
            pub.write_text(line + "\n", encoding="utf-8")
            r = subprocess.run(
                ["ssh-keygen", "-q", "-s", str(HOST_CA_KEY), "-h", "-I", key_id,
                 "-n", ",".join(names), "-V", f"-5m:+{ttl}s", "-z", str(serial), str(pub)],
                capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError("签发主机证书失败: " + (r.stderr or "").strip())
            cert = (Path(td) / "host-cert.pub").read_text().strip()
        conn.execute("UPDATE host_certs SET key_id=?, cert=? WHERE serial=?",
                     (key_id, cert, serial))
    except Exception as e:
        conn.execute("DELETE FROM host_certs WHERE serial=?", (serial,))
        conn.close()
        die(str(e))
    finally:
        conn.close()
    if args.out:
        out = Path(args.out)
        out.write_text(cert + "\n", encoding="utf-8", newline="\n")
        print(f"已写入主机证书: {out}", file=sys.stderr)
    else:
        print(cert)
    print(f"主机证书: {', '.join(names)}，指纹 {fp}，有效期 {fmt_duration(ttl)}，serial {serial}",
          file=sys.stderr)
    audit("host_cert", names=names, ttl=ttl, fingerprint=fp, key_id=key_id,
          serial=serial, out=args.out or None)


def cmd_host_certs(args) -> None:
    conn = db()
    try:
        ensure_schema(conn)
        if args.revoke:
            cur = conn.execute(
                "UPDATE host_certs SET revoked=1 WHERE serial=? AND revoked=0",
                (args.revoke,))
            if cur.rowcount != 1:
                die(f"没有可吊销的主机证书 serial {args.revoke}")
            audit("host_cert_revoked", serial=args.revoke)
            print(f"已吊销主机证书 serial {args.revoke}")
            print("客户端下次申请证书时会收到 @revoked 行；服务器上也可删除 HostCertificate。")
            return
        rows = conn.execute(
            "SELECT serial, name, fingerprint, key_id, created, valid_before, revoked "
            "FROM host_certs ORDER BY serial DESC LIMIT 200").fetchall()
    finally:
        conn.close()
    if args.json:
        print(json.dumps([dict(r) for r in rows], ensure_ascii=False))
        return
    if not rows:
        print("还没有主机证书。")
        return
    print(f"{'serial':6}  {'name':28}  {'valid_before':19}  status")
    for r in rows:
        print(f"{r['serial']:6}  {safe_text(r['name'], 28):28}  {fmt_time(r['valid_before']):19}  "
              f"{'revoked' if r['revoked'] else 'active'}")


def print_request(row: sqlite3.Row, verbose: bool = True) -> None:
    principals = ", ".join(json.loads(row["principals"]))
    print(f"  #{row['id']}  session={safe_text(row['session'], 64)}  状态={row['status']}")
    print(f"      用户:     {safe_text(row['user']) or '(旧申请未记录)'}")
    print(f"      Agent:    {safe_text(row['agent']) or '(旧申请未记录)'}")
    print(f"      目标:     {principals}")
    print(f"      有效期:   {fmt_duration(row['ttl'])}")
    if verbose:
        print(f"      理由:     {safe_text(row['reason']) or '(未填写)'}")
        print(f"      密钥指纹: {row['fingerprint']}")
        print(f"      来源 IP:  {row['client_ip']}   申请时间: {fmt_time(row['created'])}")
        if row["note"]:
            print(f"      备注:     {safe_text(row['note'])}")


def get_pending(conn, cfg, serial: int) -> sqlite3.Row:
    expire_stale(conn, cfg)
    row = conn.execute("SELECT * FROM requests WHERE id=?", (serial,)).fetchone()
    if not row:
        die(f"找不到申请 #{serial}")
    if row["status"] != "pending":
        die(f"申请 #{serial} 当前状态为 {row['status']}，不能再审批")
    return row


def approve_request(conn, cfg, row, ttl: int | None, by: str) -> int:
    ttl = ttl or row["ttl"]
    if ttl > cfg["_max_ttl"]:
        raise ValueError(f"有效期超过上限 {cfg['max_ttl']}")
    if conn.execute("SELECT 1 FROM blocked_sessions WHERE session=?",
                    (row["session"],)).fetchone():
        raise ValueError(f"session {row['session']} 已被吊销")
    conn.execute("BEGIN IMMEDIATE")
    try:
        sign(conn, cfg, row, ttl, by)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return ttl


def deny_request(conn, row, reason: str, by: str = "manual") -> bool:
    cur = conn.execute(
        "UPDATE requests SET status='denied', decided_at=?, decided_by=?, deny_reason=? "
        "WHERE id=? AND status='pending'", (time.time(), by, reason, row["id"]))
    if cur.rowcount != 1:
        return False
    audit("denied", serial=row["id"], session=row["session"], reason=reason, by=by)
    return True


def operator_name() -> str:
    return os.environ.get("SUDO_USER") or getpass.getuser() or "unknown"


def do_approve(conn, cfg, row, ttl: int | None) -> None:
    ttl = ttl or row["ttl"]
    if ttl > cfg["_max_ttl"]:
        die(f"有效期超过上限 {cfg['max_ttl']}")
    by = "manual:" + operator_name()
    try:
        approve_request(conn, cfg, row, ttl, by)
    except (ValueError, RuntimeError) as e:
        die(str(e))
    print(f"  ✓ 已批准 #{row['id']}，有效期 {fmt_duration(ttl)}（{by}）")


def do_deny(conn, row, reason: str) -> None:
    by = "manual:" + operator_name()
    if not deny_request(conn, row, reason, by):
        die(f"申请 #{row['id']} 已不是待审批状态，拒绝未生效")
    print(f"  ✗ 已拒绝 #{row['id']}（{by}）")


def approval_token(cfg: dict, row: sqlite3.Row, decision: str) -> str:
    msg = "{}:{}:{}:{}:{}:{}:{}:{}:{}".format(
        row["id"], row["approval_nonce"], decision, row["session"],
        row["user"] or "", row["agent"] or "", row["principals"], row["ttl"],
        row["fingerprint"])
    return hmac.new(cfg["approval_secret"].encode(), msg.encode(), hashlib.sha256).hexdigest()


def process_phone_decision(conn, cfg: dict, message: str) -> str:
    parts = message.strip().split(":")
    if len(parts) != 4:
        return "格式错误"
    decision, serial_s, nonce, token = parts
    decision = decision.lower()
    if decision not in ("approve", "deny"):
        return "未知决定"
    try:
        serial = int(serial_s)
    except ValueError:
        return "申请号不合法"
    if serial < 1:
        return "申请号不合法"

    expire_stale(conn, cfg)
    row = conn.execute(
        "SELECT * FROM requests WHERE id=? AND status='pending'", (serial,)).fetchone()
    if not row:
        return f"申请 #{serial} 不存在或已处理"
    if not row["approval_nonce"] or not hmac.compare_digest(nonce, row["approval_nonce"]):
        return f"申请 #{serial} 的审批 nonce 不匹配"
    if not row["approval_expires"] or row["approval_expires"] < time.time():
        return f"申请 #{serial} 的审批已过期"
    expected = approval_token(cfg, row, decision)
    if not hmac.compare_digest(token, expected):
        return f"申请 #{serial} 的审批令牌无效"

    if decision == "approve":
        try:
            approve_request(conn, cfg, row, row["ttl"], "phone")
        except (ValueError, RuntimeError) as e:
            return f"批准失败: {e}"
        return f"已批准 #{serial}"
    if not deny_request(conn, row, "手机审批拒绝", "phone"):
        return f"申请 #{serial} 已不是待审批状态"
    return f"已拒绝 #{serial}"


def _ntfy_url(cfg: dict, topic: str) -> str:
    return "{}/{}".format(cfg["ntfy_server"].rstrip("/"), topic)


def notify_ntfy(cfg: dict, row: sqlite3.Row) -> None:
    nonce = row["approval_nonce"]
    if not nonce:
        return
    action_url = _ntfy_url(cfg, cfg["ntfy_approval_topic"])

    def action(label: str, decision: str) -> str:
        token = approval_token(cfg, row, decision)
        body = "{}:{}:{}:{}".format(decision, row["id"], nonce, token)
        auth = (", headers.Authorization=Bearer " + cfg["ntfy_phone_write_token"]
                if cfg["ntfy_phone_write_token"] else "")
        return ("http, {}, {}, method=POST{}, body={}, clear=true").format(
            label, action_url, auth, body)

    actions = action("Approve", "approve") + "; " + action("Deny", "deny")
    details = [
        "申请 #{}".format(row["id"]),
        "session: {}".format(row["session"]),
        "Agent: {}".format(safe_text(row["agent"]) or "(旧申请未记录)"),
        "用户: {}".format(safe_text(row["user"]) or "(旧申请未记录)"),
        "目标: {}".format(", ".join(json.loads(row["principals"]))),
        "有效期: {}".format(fmt_duration(row["ttl"])),
        "理由: {}".format(safe_text(row["reason"]) or "(未填写)"),
        "指纹: {}".format(row["fingerprint"]),
        "批准截止: {}".format(fmt_time(row["approval_expires"])),
    ]
    if row["note"]:
        details.append("备注: {}".format(safe_text(row["note"])))
    headers = {
        "Title": "SSH cert #{} ({})".format(row["id"], row["session"]),
        "Priority": "high",
        "Tags": "key",
        "Actions": actions,
        "Content-Type": "text/plain; charset=utf-8",
    }
    if cfg["ntfy_signer_token"]:
        headers["Authorization"] = "Bearer " + cfg["ntfy_signer_token"]
    req = urllib.request.Request(
        _ntfy_url(cfg, cfg["ntfy_request_topic"]),
        data="\n".join(details).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()


def ntfy_approval_loop(cfg: dict) -> None:
    url = _ntfy_url(cfg, cfg["ntfy_approval_topic"]) + "/json?since=24h"
    delay = 5
    while True:
        try:
            headers = ({"Authorization": "Bearer " + cfg["ntfy_signer_token"]}
                       if cfg["ntfy_signer_token"] else {})
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=120) as resp:
                delay = 5
                for raw in resp:
                    line = raw.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if event.get("event") != "message":
                        continue
                    conn = db()
                    try:
                        result = process_phone_decision(conn, cfg, event.get("message") or "")
                    except Exception as e:  # noqa: BLE001
                        result = f"处理失败: {e}"
                    finally:
                        conn.close()
                    sys.stderr.write(f"[{fmt_time(time.time())}] 手机审批: {result}\n")
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"ntfy 审批订阅失败: {e}（{delay}s 后重试）\n")
            time.sleep(delay)
            delay = min(delay * 2, 60)
        else:
            time.sleep(1)


def cmd_pending(args) -> None:
    cfg = load_config()
    conn = db()
    expire_stale(conn, cfg)
    rows = conn.execute("SELECT * FROM requests WHERE status='pending' ORDER BY id").fetchall()
    if not rows:
        print("没有待审批的申请。")
    for r in rows:
        print_request(r)
        print()


def cmd_approve(args) -> None:
    cfg = load_config()
    conn = db()
    row = get_pending(conn, cfg, args.serial)
    do_approve(conn, cfg, row, parse_duration(args.ttl) if args.ttl else None)


def cmd_deny(args) -> None:
    cfg = load_config()
    conn = db()
    row = get_pending(conn, cfg, args.serial)
    do_deny(conn, row, args.reason or "")


def cmd_watch(args) -> None:
    cfg = load_config()
    print("等待新的证书申请…（Ctrl-C 退出）")
    seen_skip: set[int] = set()
    try:
        while True:
            conn = db()
            expire_stale(conn, cfg)
            rows = conn.execute("SELECT * FROM requests WHERE status='pending' ORDER BY id").fetchall()
            rows = [r for r in rows if r["id"] not in seen_skip]
            if not rows:
                conn.close()
                time.sleep(2)
                continue
            for row in rows:
                print("\n" + "─" * 60)
                print("新的 SSH 证书申请:")
                print_request(row)
                while True:
                    ans = input("  [y] 批准  [n] 拒绝  [t] 修改有效期后批准  [s] 跳过 > ").strip().lower()
                    try:
                        if ans == "y":
                            do_approve(conn, cfg, get_pending(conn, cfg, row["id"]), None)
                        elif ans == "t":
                            ttl = parse_duration(input("  有效期（如 30m、1h）> "))
                            do_approve(conn, cfg, get_pending(conn, cfg, row["id"]), ttl)
                        elif ans == "n":
                            reason = input("  拒绝理由（可留空）> ").strip()
                            do_deny(conn, get_pending(conn, cfg, row["id"]), reason)
                        elif ans == "s":
                            seen_skip.add(row["id"])
                        else:
                            continue
                    except ValueError as e:
                        print(f"  {e}")
                        continue
                    except (RuntimeError, sqlite3.Error) as e:
                        # 另一个审批进程抢先处理、或 ssh-keygen/数据库临时失败。
                        print(f"  操作失败: {e}")
                        break
                    except SystemExit:
                        pass  # get_pending 发现状态已变化（例如已过期），继续下一条
                    break
            conn.close()
    except (KeyboardInterrupt, EOFError):
        print()


def cmd_grant(args) -> None:
    cfg = load_config()
    if not SESSION_RE.fullmatch(args.session):
        die("session 不合法")
    conn = db()
    try:
        ensure_schema(conn)
        blocked = conn.execute("SELECT 1 FROM blocked_sessions WHERE session=?",
                               (args.session,)).fetchone()
    finally:
        conn.close()
    if blocked:
        die(f"session {args.session} 已被吊销，不能创建预授权")
    try:
        principals = build_principals(args.host or [], args.group or [], args.user, cfg)
        max_ttl = parse_duration(args.max_ttl)
        expires = parse_duration(args.expires)
    except ValueError as e:
        die(str(e))
    if max_ttl > cfg["_max_ttl"]:
        die(f"max-ttl 超过全局上限 {cfg['max_ttl']}")
    if args.max_uses is not None and args.max_uses < 0:
        die("--max-uses 不能为负数（0 表示不限）")
    max_uses = None if args.max_uses == 0 else args.max_uses
    token = "agt_" + secrets.token_urlsafe(32)
    conn = db()
    cur = conn.execute(
        "INSERT INTO grants (token_hash, session, user, principals, max_ttl, created, expires, max_uses, note) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (hash_token(token), args.session, args.user, json.dumps(principals), max_ttl, time.time(),
         time.time() + expires, max_uses, args.note),
    )
    audit("grant_created", grant_id=cur.lastrowid, session=args.session, user=args.user,
          principals=principals, max_ttl=max_ttl, expires_in=expires,
          max_uses=max_uses, note=args.note)
    print(f"已创建预授权 #{cur.lastrowid}")
    print(f"  session:  {args.session}")
    print(f"  用户:     {args.user}")
    print(f"  范围:     {', '.join(principals)}")
    print(f"  单张证书最长有效期: {fmt_duration(max_ttl)}")
    print(f"  预授权有效至: {fmt_time(time.time() + expires)}"
          + (f"，最多使用 {max_uses} 次" if max_uses is not None else "，使用次数不限"))
    print()
    print("把下面的令牌交给这个 session 的 Agent（只显示这一次）:")
    print(f"  AGENT_CERT_GRANT={token}")


def cmd_grants(args) -> None:
    conn = db()
    q = "SELECT * FROM grants"
    if not args.all:
        q += " WHERE revoked=0 AND expires > ?"
    rows = conn.execute(q + " ORDER BY id", () if args.all else (time.time(),)).fetchall()
    if not rows:
        print("没有有效的预授权。")
    for g in rows:
        state = "已作废" if g["revoked"] else ("已过期" if g["expires"] < time.time() else "有效")
        uses = f"{g['uses']}/{g['max_uses']}" if g["max_uses"] is not None else f"{g['uses']}/不限"
        print(f"  #{g['id']}  session={g['session']}  user={g['user'] or '?'}  [{state}]  使用 {uses}")
        print(f"      范围: {', '.join(json.loads(g['principals']))}  单张最长 {fmt_duration(g['max_ttl'])}"
              f"  到期 {fmt_time(g['expires'])}" + (f"  备注: {g['note']}" if g["note"] else ""))


def cmd_revoke_grant(args) -> None:
    conn = db()
    cur = conn.execute("UPDATE grants SET revoked=1 WHERE id=?", (args.grant_id,))
    if cur.rowcount != 1:
        die(f"找不到预授权 #{args.grant_id}")
    audit("grant_revoked", grant_id=args.grant_id)
    print(f"已作废预授权 #{args.grant_id}（已签出的证书不受影响，如需立即失效请用 agentca revoke）")


def cmd_tokens(args) -> None:
    conn = db()
    try:
        ensure_schema(conn)
        if args.create:
            name = args.create.strip().lower()
            if name in ("legacy", "local"):
                die(f"Agent 名称 {name} 是保留名")
            if not AGENT_RE.fullmatch(name):
                die("Agent 名称不合法（小写字母数字开头，可含 . _ -，最长 64）")
            if conn.execute("SELECT 1 FROM client_tokens WHERE name=?", (name,)).fetchone():
                die(f"Agent token 已存在: {name}")
            token = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO client_tokens (name, token_hash, created) VALUES (?, ?, ?)",
                (name, hash_token(token), time.time()),
            )
            audit("client_token_created", name=name)
            print(f"Agent {name} 的 API token（只显示一次）:")
            print(token)
            print("在 Agent 上设置 AGENT_CERT_TOKEN 为此值。", file=sys.stderr)
            return
        if args.revoke:
            name = args.revoke.strip().lower()
            cur = conn.execute("UPDATE client_tokens SET disabled=1 WHERE name=?", (name,))
            if cur.rowcount != 1:
                die(f"没有 Agent token: {name}")
            audit("client_token_revoked", name=name)
            print(f"已作废 Agent token: {name}")
            return
        rows = conn.execute(
            "SELECT name, created, last_seen, disabled FROM client_tokens ORDER BY name"
        ).fetchall()
    finally:
        conn.close()
    if not rows:
        print("还没有 Agent token。用 agentca tokens --create NAME 创建。")
        return
    print(f"{'name':28}  {'created':19}  {'last_seen':19}  status")
    for r in rows:
        print(f"{safe_text(r['name'], 28):28}  {fmt_time(r['created']):19}  "
              f"{fmt_time(r['last_seen']):19}  {'disabled' if r['disabled'] else 'active'}")


def cmd_servers(args) -> None:
    cfg = load_config()
    if args.script:
        server = (args.server or cfg["server_url"] or "").strip().rstrip("/")
        if not server or not re.fullmatch(r"https?://[^\s,;]+", server):
            die("需要 --server 或配置 server_url（http(s)://...）")
        if not server.startswith("https://"):
            die("生成注册脚本要求 https://；注册令牌不能走明文 HTTP")
        name = ""
        token = ""
        if args.name:
            try:
                name = _server_name(args.name)
            except ValueError as e:
                die(str(e))
            token = secrets.token_urlsafe(32)
            conn = db()
            try:
                ensure_schema(conn)
                conn.execute(
                    "INSERT INTO server_invites (name, token_hash, created, expires, used) "
                    "VALUES (?, ?, ?, ?, 0) "
                    "ON CONFLICT(name) DO UPDATE SET token_hash=excluded.token_hash, "
                    "created=excluded.created, expires=excluded.expires, used=0",
                    (name, hash_token(token), time.time(), time.time() + 3600),
                )
            finally:
                conn.close()
            audit("server_invite_created", name=name)
        elif cfg["server_register_token"]:
            token = cfg["server_register_token"]
        else:
            die("需要 --name 才能生成一台服务器的一次性注册脚本")
        setup_path = Path(os.environ.get("AGENTCA_SERVER_SETUP")
                          or Path(__file__).with_name("server-setup.sh"))
        try:
            setup_text = setup_path.read_text(encoding="utf-8")
        except OSError as e:
            die(f"读取 {setup_path} 失败: {e}")
        try:
            ca_pub = CA_PUB.read_text(encoding="utf-8")
            script = make_setup_script(server, token, setup_text, ca_pub, name or None)
        except (OSError, ValueError) as e:
            die(f"生成注册脚本失败: {e}")
        if name:
            print(f"已为 {name} 生成一次性注册令牌（1 小时内有效）", file=sys.stderr)
        if args.out:
            out = Path(args.out)
            try:
                out.write_text(script, encoding="utf-8", newline="\n")
                try:
                    os.chmod(out, 0o700)
                except OSError:
                    pass
            except OSError as e:
                die(f"写入 {out} 失败: {e}")
            print(f"已写入 {out}（0700，包含注册令牌，不要提交到仓库）")
        else:
            sys.stderr.write("警告: 输出包含注册令牌，请重定向到 0600 文件，不要贴到日志\n")
            sys.stdout.buffer.write(script.encode("utf-8"))
        return
    if args.token:
        if not cfg["server_register_token"]:
            die("server_register_token 未设置，自动登记已禁用")
        print(cfg["server_register_token"])
        return
    if args.remove:
        conn = db()
        try:
            ensure_schema(conn)
            cur = conn.execute("DELETE FROM servers WHERE name=?", (args.remove,))
        finally:
            conn.close()
        if cur.rowcount == 0:
            die(f"没有登记服务器 {args.remove}")
        audit("server_removed", name=args.remove)
        print(f"已移除服务器登记: {args.remove}")
        return
    conn = db()
    try:
        ensure_schema(conn)
        rows = server_list(conn)
    finally:
        conn.close()
    if args.json:
        print(json.dumps({"servers": rows}, ensure_ascii=False))
        return
    if not rows:
        print("还没有登记服务器。")
        return
    print(f"{'name':24}  {'groups':20}  {'users':20}  {'last_seen':19}")
    for r in rows:
        print(f"{safe_text(r['name'], 24):24}  {safe_text(','.join(r['groups']), 20):20}  "
              f"{safe_text(','.join(r['users']), 20):20}  {fmt_time(r['last_seen']):19}")


def cmd_log(args) -> None:
    cfg = load_config()
    conn = db()
    expire_stale(conn, cfg)
    q, params = "SELECT * FROM requests", []
    conds = []
    if args.session:
        conds.append("session = ?")
        params.append(args.session)
    if args.active:
        conds.append("status='approved' AND revoked=0 AND valid_before > ?")
        params.append(time.time())
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id DESC LIMIT ?"
    params.append(args.limit)
    rows = conn.execute(q, params).fetchall()
    if args.json:
        for r in rows:
            d = dict(r)
            d.pop("token", None)
            d.pop("approval_nonce", None)
            d.pop("approval_expires", None)
            d["principals"] = json.loads(d["principals"])
            print(json.dumps(d, ensure_ascii=False))
        return
    if not rows:
        print("台账为空。")
        return
    now = time.time()
    print(f"{'#':>4}  {'申请时间':19}  {'session':24}  {'状态':8}  {'到期':19}  目标")
    for r in rows:
        status = r["status"]
        if status == "approved":
            if r["revoked"]:
                status = "revoked"
            elif r["valid_before"] < now:
                status = "expired"
            else:
                status = "active"
            if (r["decided_by"] or "").startswith("grant:"):
                status += "*"
        print(f"{r['id']:>4}  {fmt_time(r['created']):19}  {safe_text(r['session'], 24):24}  "
              f"{status:8}  {fmt_time(r['valid_before']):19}  {', '.join(json.loads(r['principals']))}")
    print("\n(* 表示通过预授权自动签发)")


def rebuild_krl(cfg: dict) -> None:
    conn = db()
    serials = [r[0] for r in conn.execute("SELECT id FROM requests WHERE revoked=1 ORDER BY id")]
    conn.close()
    target = Path(cfg["_krl"])
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        spec = Path(td) / "spec"
        spec.write_text("".join(f"serial: {s}\n" for s in serials))
        # 在目标目录里生成，最后用 os.replace 原子替换：sshd 不会读到半截 KRL。
        fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", dir=str(target.parent))
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        tmp = Path(tmp_name)
        try:
            subprocess.run(["ssh-keygen", "-q", "-k", "-f", str(tmp), "-s", str(CA_PUB), str(spec)],
                           check=True, capture_output=True)
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass


def cmd_rebuild_krl(args) -> None:
    cfg = load_config()
    rebuild_krl(cfg)
    print(f"KRL 已重建: {cfg['_krl']}")


def cmd_unblock_session(args) -> None:
    conn = db()
    cur = conn.execute("DELETE FROM blocked_sessions WHERE session=?", (args.session,))
    conn.close()
    if cur.rowcount == 0:
        die(f"session {args.session} 没有被阻止")
    audit("unblocked", session=args.session)
    print(f"已解除对 session {args.session} 的阻止")


def cmd_revoke(args) -> None:
    cfg = load_config()
    conn = db()
    ensure_schema(conn)
    blocked = 0
    if args.serial:
        cur = conn.execute("UPDATE requests SET revoked=1 WHERE id=? AND status='approved'", (args.serial,))
        what = f"#{args.serial}"
        n = cur.rowcount
        grants = pending = 0
    elif args.session:
        cur = conn.execute(
            "UPDATE requests SET revoked=1 WHERE session=? AND status='approved' AND revoked=0",
            (args.session,))
        n = cur.rowcount
        grants = conn.execute(
            "UPDATE grants SET revoked=1 WHERE session=? AND revoked=0",
            (args.session,)).rowcount
        pending = conn.execute(
            "UPDATE requests SET status='denied', decided_at=?, decided_by='revoke', "
            "deny_reason='session revoked' WHERE session=? AND status='pending'",
            (time.time(), args.session)).rowcount
        conn.execute(
            "INSERT OR REPLACE INTO blocked_sessions (session, created, reason) VALUES (?, ?, ?)",
            (args.session, time.time(), "revoked"))
        blocked = 1
        what = f"session {args.session} 的全部证书、预授权和待审批申请"
    else:
        die("需要 --serial 或 --session")
    conn.close()
    if args.serial and n == 0:
        die("没有找到可吊销的证书")
    audit("revoked", serial=args.serial, session=args.session, count=n,
          grants=grants, pending=pending, blocked=blocked)
    rebuild_krl(cfg)
    print(f"已吊销 {what}（证书 {n} 张，预授权 {grants} 个，待审批 {pending} 个），KRL 已更新: {cfg['_krl']}")
    if blocked:
        print(f"session {args.session} 已被阻止，新申请会被拒绝；解除用: agentca unblock-session {args.session}")
    print("请把这个文件分发到所有服务器的 /etc/ssh/agentca/revoked.krl，例如:")
    print(f"  ansible all -b -m copy -a 'src={cfg['_krl']} dest=/etc/ssh/agentca/revoked.krl mode=0644'")
    print("（证书本身很快会过期；只有需要立即失效时才需要分发。sshd 每次认证都会重新读取该文件，无需重启。）")


# --------------------------------------------------------------------------- #

def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, OSError):
            pass
    p = argparse.ArgumentParser(prog="agentca", description="AI Agent 短期 SSH 证书签发服务")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="初始化 CA、配置和台账")
    s.add_argument("--comment", default="agentca", help="CA 密钥注释")
    s.set_defaults(fn=cmd_init)

    sub.add_parser("serve", help="启动签发服务").set_defaults(fn=cmd_serve)
    sub.add_parser("watch", help="交互式审批").set_defaults(fn=cmd_watch)
    sub.add_parser("pending", help="列出待审批申请").set_defaults(fn=cmd_pending)
    s = sub.add_parser("ca-pubkey", help="打印 CA 公钥")
    s.add_argument("--host", action="store_true", help="打印主机 CA 公钥")
    s.add_argument("--fingerprint", action="store_true", help="只打印 SHA256 指纹")
    s.set_defaults(fn=cmd_ca_pubkey)

    s = sub.add_parser("host-cert", help="签发服务器主机证书")
    s.add_argument("--name", action="append", required=True,
                   help="主机名或 IP，可多次指定（客户端连接时用哪个就签哪个）")
    s.add_argument("--pubkey-file", help="服务器 host 公钥文件")
    s.add_argument("--pubkey", help="直接给出 host 公钥内容")
    s.add_argument("--ttl", default="90d", help="有效期（默认 90d，最长 365d）")
    s.add_argument("--out", help="证书输出文件；不写则输出到 stdout")
    s.set_defaults(fn=cmd_host_cert)

    s = sub.add_parser("host-certs", help="列出发出的主机证书")
    s.add_argument("--json", action="store_true")
    s.add_argument("--revoke", type=int, metavar="SERIAL", help="吊销主机证书")
    s.set_defaults(fn=cmd_host_certs)

    s = sub.add_parser("approve", help="批准申请")
    s.add_argument("serial", type=int)
    s.add_argument("--ttl", help="覆盖有效期，如 30m")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("deny", help="拒绝申请")
    s.add_argument("serial", type=int)
    s.add_argument("--reason", default="")
    s.set_defaults(fn=cmd_deny)

    s = sub.add_parser("grant", help="创建预授权令牌")
    s.add_argument("--session", required=True)
    s.add_argument("--user", required=True, help="证书绑定的 Unix 用户")
    s.add_argument("--host", action="append", help="可多次指定")
    s.add_argument("--group", action="append", help="可多次指定")
    s.add_argument("--max-ttl", default="2h", help="单张证书最长有效期（默认 2h）")
    s.add_argument("--expires", default="2h", help="预授权本身的有效期（默认 2h）")
    s.add_argument("--max-uses", type=int, default=1, help="最多签发几次（默认 1；0 表示不限）")
    s.add_argument("--note", default=None)
    s.set_defaults(fn=cmd_grant)

    s = sub.add_parser("grants", help="列出预授权")
    s.add_argument("--all", action="store_true", help="包括已过期/已作废")
    s.set_defaults(fn=cmd_grants)

    s = sub.add_parser("revoke-grant", help="作废预授权")
    s.add_argument("grant_id", type=int)
    s.set_defaults(fn=cmd_revoke_grant)

    s = sub.add_parser("tokens", help="管理每个 Agent 的 API token")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--create", metavar="NAME", help="创建并只打印一次 token")
    g.add_argument("--revoke", metavar="NAME", help="作废 token")
    s.add_argument("--list", action="store_true", help="列出 token（默认）")
    s.set_defaults(fn=cmd_tokens)

    s = sub.add_parser("servers", help="列出已登记的服务器（不含 IP）")
    s.add_argument("--json", action="store_true")
    s.add_argument("--token", action="store_true", help="打印服务器注册令牌")
    s.add_argument("--script", action="store_true", help="生成自带 server/token 的一键注册脚本")
    s.add_argument("--name", help="生成脚本时绑定的一次性服务器名（推荐）")
    s.add_argument("--server", help="生成脚本时嵌入的签发服务地址；默认用 server_url")
    s.add_argument("--out", help="脚本输出路径；不写则输出到 stdout")
    s.add_argument("--remove", metavar="NAME", help="移除一个服务器登记；之后可重新注册")
    s.set_defaults(fn=cmd_servers)

    s = sub.add_parser("log", help="查看台账")
    s.add_argument("--session")
    s.add_argument("--active", action="store_true", help="只看当前有效的证书")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_log)

    sub.add_parser("rebuild-krl", help="重建 KRL（恢复用）").set_defaults(fn=cmd_rebuild_krl)

    s = sub.add_parser("unblock-session", help="解除被吊销 session 的阻止")
    s.add_argument("session")
    s.set_defaults(fn=cmd_unblock_session)

    s = sub.add_parser("revoke", help="吊销证书并更新 KRL")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--serial", type=int)
    g.add_argument("--session")
    s.set_defaults(fn=cmd_revoke)

    os.umask(0o077)  # 新建的文件（台账、审计日志）只有本用户可读
    args = p.parse_args()
    if args.cmd == "host-cert" and bool(args.pubkey_file) == bool(args.pubkey):
        die("host-cert 需要且只能指定 --pubkey-file 或 --pubkey 之一")
    if args.cmd != "init" and not DB_PATH.exists():
        die(f"未找到台账 {DB_PATH}，请先运行: agentca init")
    args.fn(args)


if __name__ == "__main__":
    main()
