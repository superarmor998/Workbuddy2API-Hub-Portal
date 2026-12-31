"""安全原语：口令散列、会话令牌、CSRF、限流、来源地址推导、TOTP。

几条刻意的选择
--------------
* 口令用 ``scrypt``（标准库，无第三方依赖），参数 N=2^15 / r=8 / p=1，
  单次约 32 MiB 内存，足够让离线爆破变贵；DB 里存算法与参数，便于日后升级。
* 会话令牌只存 SHA-256 摘要：数据库泄漏时不能直接拿来登录。
* IP 只采信可信代理的 ``X-Forwarded-For``，取**最右侧非可信**那一跳，
  客户端自己塞的 XFF 前缀不会被当成来源地址。
* 对外地址（网关 Base URL）**完全由请求推导**，不做任何硬编码；推导失败
  就报错，而不是悄悄回落到 127.0.0.1。
"""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import struct
import threading
import time

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?$")
CODE_RE = re.compile(r"^\d{6}$")

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LEN = 32
CODE_ITERATIONS = 120000

COMMON_PASSWORDS = {
    "1234567890", "12345678901", "qwertyuiop", "qwerty123456", "password123",
    "password1234", "1111111111", "abc123456789", "iloveyou123", "admin123456",
    "letmein1234", "welcome123", "woaini1314", "a1234567890", "qq123456789",
    "1qaz2wsx3edc", "zaq12wsxcde3", "adminadmin", "root123456", "p@ssw0rd123",
}


class SecurityError(Exception):
    pass


# ------------------------------------------------------------------ 口令 / 摘要
def hash_password(password):
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N,
                            r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_LEN,
                            maxmem=SCRYPT_N * SCRYPT_R * 128 * 2)
    return "scrypt$%d$%d$%d$%s$%s" % (
        SCRYPT_N, SCRYPT_R, SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password, stored):
    if not isinstance(password, str):
        return False
    try:
        scheme, n, r, p, salt_b64, hash_b64 = str(stored or "").split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        n, r, p = int(n), int(r), int(p)
        if not (2 ** 14 <= n <= 2 ** 17 and 1 <= r <= 16 and 1 <= p <= 4):
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                                dklen=len(expected),
                                maxmem=n * r * 128 * 2)
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError, binascii.Error, MemoryError):
        return False


def password_problem(password, email="", min_length=10):
    """返回中文提示字符串；通过校验时返回空串。"""
    if password is None:
        password = ""
    if not isinstance(password, str):
        return "密码必须是字符串"
    if len(password) < min_length:
        return "密码至少 %d 位" % min_length
    if len(password) > 200:
        return "密码过长"
    if password.lower() in COMMON_PASSWORDS:
        return "这个密码太常见，请换一个"
    local = str(email or "").split("@")[0].lower()
    if local and len(local) >= 4 and (local in password.lower() or password.lower() in local):
        return "密码不能与邮箱账号部分相同"
    if len(set(password)) < 4:
        return "密码重复字符过多"
    return ""


def new_token(nbytes=32):
    return secrets.token_urlsafe(nbytes)


def token_digest(token):
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def code_digest(email, code, salt=None):
    salt = salt or os.urandom(16)
    raw = ("%s|%s" % (str(email).strip().lower(), str(code).strip())).encode("utf-8")
    digest = hashlib.pbkdf2_hmac("sha256", raw, salt, CODE_ITERATIONS)
    return "%s$%s" % (base64.b64encode(salt).decode("ascii"),
                      base64.b64encode(digest).decode("ascii"))


def code_matches(email, code, stored):
    try:
        salt_b64, _digest_b64 = str(stored or "").split("$")
        salt = base64.b64decode(salt_b64)
    except (ValueError, TypeError, binascii.Error):
        return False
    return hmac.compare_digest(code_digest(email, code, salt), stored)


def new_email_code():
    return "%06d" % secrets.randbelow(1000000)


def new_api_key():
    """与网关面板同一量级的熵（36 字节 URL-safe ≈ 288 bit）。"""
    return "sk-wb-" + secrets.token_urlsafe(36)


def mask_key(key):
    key = str(key or "")
    if len(key) <= 12:
        return "*" * len(key)
    return key[:7] + "*" * 6 + key[-4:]


# ---------------------------------------------------------------------- 限流
class RateLimiter(object):
    """进程内滑动窗口限流：键 = (动作, 主体)，超限返回可等待秒数。"""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def _prune(self, now):
        for key in list(self._hits):
            stamps = [t for t in self._hits[key] if now - t < 3600]
            if stamps:
                self._hits[key] = stamps
            else:
                self._hits.pop(key, None)

    def hit(self, bucket, subject, limit, window_seconds):
        """记一次命中；返回 0 表示放行，否则返回需要等待的秒数。"""
        if limit <= 0:
            return 0
        now = self._clock()
        key = (str(bucket), str(subject).lower())
        with self._lock:
            stamps = [t for t in self._hits.get(key, []) if now - t < window_seconds]
            if len(stamps) >= limit:
                self._hits[key] = stamps
                return max(1, int(window_seconds - (now - stamps[0])) + 1)
            stamps.append(now)
            self._hits[key] = stamps
            if len(self._hits) > 50000:
                self._prune(now)
        return 0

    def clear(self, bucket, subject):
        with self._lock:
            self._hits.pop((str(bucket), str(subject).lower()), None)

    def count(self, bucket, subject, window_seconds):
        now = self._clock()
        with self._lock:
            stamps = [t for t in self._hits.get((str(bucket), str(subject).lower()), [])
                      if now - t < window_seconds]
        return len(stamps)


# ---------------------------------------------------------------- IP / 来源
def parse_networks(values, strict=False):
    nets = []
    for raw in values or []:
        raw = str(raw or "").strip()
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            if strict:
                raise ValueError("非法 IP 或网段：%s" % raw)
            continue
    return nets


def ip_in_networks(ip, values):
    """IP 是否命中 IP/CIDR 列表（用于 exempt_ips 等配置）。"""
    addr = None
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    for raw in values or []:
        raw = str(raw or "").strip()
        if not raw:
            continue
        try:
            if "/" in raw:
                if addr in ipaddress.ip_network(raw, strict=False):
                    return True
            elif addr == ipaddress.ip_address(raw):
                return True
        except ValueError:
            continue
    return False


def is_trusted_proxy(ip, networks):
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _strip_ip_port(raw):
    """兼容 X-Forwarded-For 中带端口的跳（IPv4:port / [IPv6]:port）。"""
    text = str(raw or "").strip()
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            return text[1:end]
        return text
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host
    return text


def normalize_ip(raw):
    raw = str(raw or "").strip()
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    for candidate in (raw, _strip_ip_port(raw)):
        try:
            value = str(ipaddress.ip_address(candidate))
            if value.startswith("::ffff:"):
                value = value[7:]
            return value
        except ValueError:
            continue
    return ""


def client_ip(peer, forwarded_for, networks):
    """取真实客户端地址。

    ``X-Forwarded-For`` 是 ``客户端, 代理1, 代理2`` 的顺序。只有当对端是
    可信代理时才读它，并从右往左跳过可信代理，取第一个非可信地址——客户端
    伪造的前缀因此无效。
    """
    peer = normalize_ip(peer)
    if not is_trusted_proxy(peer, networks) or not forwarded_for:
        return peer
    hops = []
    for part in str(forwarded_for).split(","):
        addr = normalize_ip(part)
        if addr:
            hops.append(addr)
    if not hops:
        return peer
    chain = hops + [peer]
    for addr in reversed(chain):
        if is_trusted_proxy(addr, networks):
            continue
        return addr
    return chain[0]


_METADATA_HOSTNAMES = {
    "metadata", "metadata.google.internal", "metadata.google.internal.",
    "metadata.azure.com", "instance-data", "instance-data.ec2.internal",
}


_METADATA_ADDRESSES = {
    "169.254.169.254", "169.254.170.2", "169.254.169.123",
    "100.100.100.200", "fd00:ec2::254",
}


def _legacy_ipv4(name):
    """解析 inet_aton 风格的非标准 IPv4 写法（十进制/八进制/十六进制/简写）。"""
    parts = str(name or "").split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        if not part:
            return None
        lower = part.lower()
        try:
            if lower.startswith("0x"):
                digits = lower[2:]
                if not digits or any(ch not in "0123456789abcdef" for ch in digits):
                    return None
                values.append(int(digits, 16))
            elif len(part) > 1 and part.startswith("0"):
                if any(ch not in "01234567" for ch in part[1:]):
                    return None
                values.append(int(part, 8))
            elif part.isdigit():
                values.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if any(value < 0 for value in values):
        return None
    if len(values) == 1:
        return ipaddress.IPv4Address(values[0]) if values[0] <= 0xFFFFFFFF else None
    if len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            return None
        packed = ((values[0] << 24) | (values[1] << 16) |
                  (values[2] << 8) | values[3])
    return ipaddress.IPv4Address(packed)


def _outbound_address_problem(address, allow_private=False):
    if address.version == 6 and getattr(address, "ipv4_mapped", None) is not None:
        address = address.ipv4_mapped
    if str(address) in _METADATA_ADDRESSES:
        return "禁止访问云元数据地址"
    if address.is_link_local:
        return "禁止访问链路本地地址"
    if address.is_multicast or address.is_unspecified:
        return "禁止访问组播或未指定地址"
    if address.is_reserved and not (address.is_loopback or address.is_private):
        return "禁止访问保留地址"
    if not allow_private and (address.is_loopback or address.is_private):
        return "禁止访问回环或私网地址（需显式开启 security.allow_private_targets）"
    return ""


def validate_outbound_host(host, allow_private=False):
    """校验出站目标主机：拒绝云元数据、链路本地、组播、未指定与保留地址。

    同时拒绝 ``.localhost`` 与十进制/八进制/十六进制等非标准 IPv4 字面量，
    并通过 ``socket.getaddrinfo`` 解析域名，任一解析结果命中受限地址即拒绝。
    私网/回环地址仅在显式 ``allow_private=True``（本地网关部署开关）时允许。
    返回规范化后的主机名（小写，不含方括号）。
    """
    raw = str(host or "").strip().strip("[]")
    name = raw.lower().rstrip(".")
    if not name:
        raise ValueError("目标主机为空")
    if name in _METADATA_HOSTNAMES or name.endswith(".metadata.google.internal"):
        raise ValueError("禁止访问云元数据地址")
    if name.endswith(".localhost"):
        raise ValueError("禁止访问 .localhost 主机")
    if name == "localhost" and not allow_private:
        raise ValueError("禁止访问回环或私网地址（需显式开启 security.allow_private_targets）")
    if "%" in name:
        raise ValueError("禁止使用带作用域的地址")
    address = None
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        address = None
    if address is not None:
        problem = _outbound_address_problem(address, allow_private=allow_private)
        if problem:
            raise ValueError(problem)
        return name
    legacy = _legacy_ipv4(name)
    if legacy is not None:
        raise ValueError("禁止使用非标准数字 IP 形式")
    # 看起来像数字 IP 但范围非法的字面量同样拒绝，避免不同解析器行为差异。
    numeric_parts = [part for part in name.split(".") if part]
    if numeric_parts and all(
            re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", part) for part in numeric_parts):
        raise ValueError("禁止使用非标准数字 IP 形式")
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        infos = []
    for info in infos or []:
        try:
            resolved_text = str(info[4][0]).split("%", 1)[0]
            resolved = ipaddress.ip_address(resolved_text)
        except (IndexError, TypeError, ValueError):
            continue
        if resolved.version == 6 and getattr(resolved, "ipv4_mapped", None) is not None:
            resolved = resolved.ipv4_mapped
        problem = _outbound_address_problem(resolved, allow_private=allow_private)
        if problem:
            raise ValueError("%s（域名 %s 解析到受限地址）" % (problem, name))
    return name

def _host_name(host):
    host = str(host or "").strip().lower()
    if host.startswith("["):
        end = host.find("]")
        if end > 0:
            return host[1:end]
        return host
    if host.count(":") == 1:
        name, port = host.rsplit(":", 1)
        if port.isdigit():
            return name
    return host


def host_allowed(host, allowed_hosts):
    host = str(host or "").strip().lower()
    if not allowed_hosts:
        return True
    name = _host_name(host)
    for pattern in allowed_hosts:
        pattern = str(pattern).strip().lower()
        if pattern.startswith("[") and pattern.endswith("]"):
            pattern = pattern[1:-1]
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if name.endswith(suffix) and name[:-len(suffix)]:
                return True
        elif name == pattern or host == pattern:
            return True
    return False


def safe_host(raw):
    """校验 Host / X-Forwarded-Host，拒绝除主机名/IP+端口以外的任何东西。"""
    host = str(raw or "").strip()
    if not host or len(host) > 259:
        return ""
    if any(ch in host for ch in " /\\?#@\x00\r\n\t\""):
        return ""
    if host.startswith("["):
        end = host.find("]")
        if end <= 0:
            return ""
        literal = host[1:end]
        rest = host[end + 1:]
        try:
            addr = ipaddress.ip_address(literal)
        except ValueError:
            return ""
        if addr.version != 6:
            return ""
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return ""
            if not 0 <= int(rest[1:]) <= 65535:
                return ""
        return host.lower()
    if not HOST_RE.match(host):
        return ""
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if ":" in name:
        return ""
    if host.count(":") == 1:
        port = host.rsplit(":", 1)[1]
        if not port.isdigit() or not 0 <= int(port) <= 65535:
            return ""
    if ".." in name or name.startswith(".") or name.endswith("."):
        return ""
    if name.lower() in ("localhost",):
        return host.lower()
    return host.lower()


def first_header_value(raw):
    return str(raw or "").split(",")[0].strip()


def public_origin(cfg, headers, peer):
    """推导对外 origin（不含路径）。

    优先 ``public_url``；否则用请求的 Host / X-Forwarded-*。任何不合规的
    主机名都抛 ``SecurityError``，让调用方返回 400，而不是把用户导向一个
    攻击者可控的地址。
    """
    if cfg.get("public_url"):
        return cfg["public_url"]
    networks = parse_networks(cfg.get("trusted_proxies"))
    scheme = "http"
    host = safe_host(first_header_value(headers.get("Host")))
    if is_trusted_proxy(normalize_ip(peer), networks):
        proto = first_header_value(headers.get("X-Forwarded-Proto")).lower()
        if proto in ("http", "https"):
            scheme = proto
        forwarded_host = safe_host(first_header_value(headers.get("X-Forwarded-Host")))
        if forwarded_host:
            host = forwarded_host
        elif host and ":" not in host:
            port = first_header_value(headers.get("X-Forwarded-Port"))
            if port.isdigit() and port not in ("80", "443"):
                host = "%s:%s" % (host, port)
    if not host:
        raise SecurityError("无法从请求中确定访问地址")
    if not host_allowed(host, cfg.get("allowed_hosts")):
        raise SecurityError("当前访问域名未被允许")
    return "%s://%s" % (scheme, host)


def gateway_base_url(cfg, headers, peer):
    """对外 API 地址。

    正常（同域反代）= 站点 origin + ``public_gateway_path``。
    本机多端口直连等拓扑可用 ``gateway.public_base_url`` 单独覆盖；
    **不能复用 ``public_url``**——后者属于站点 origin，参与 Origin/CSRF/Cookie 校验，
    两者混用会把 8090 的页面请求误判成来自 8788。
    """
    override = str((cfg.get("gateway") or {}).get("public_base_url") or "").strip()
    if override:
        return override.rstrip("/")
    return public_origin(cfg, headers, peer) + cfg["public_gateway_path"]


def cookie_secure(cfg, origin):
    mode = cfg["security"]["cookie_secure"]
    if mode == "always":
        return True
    if mode == "never":
        return False
    return str(origin or "").startswith("https://")


# ---------------------------------------------------------------------- 邮箱
def normalize_email(raw):
    email = str(raw or "").strip().lower()
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        return ""
    if ".." in email.split("@")[0]:
        return ""
    return email


def email_domain_blocked(email, blocked_domains):
    """一次性邮箱拦截：命中本域或任意子域都拒绝。"""
    domain = str(email or "").rsplit("@", 1)[-1].strip().lower().rstrip(".")
    if not domain:
        return False
    for raw in blocked_domains or []:
        blocked = str(raw or "").strip().lower().lstrip("@").rstrip(".")
        if blocked and (domain == blocked or domain.endswith("." + blocked)):
            return True
    return False


def email_domain_allowed(email, allowed_domains):
    """白名单非空时仅放行本域或任意子域；空列表/None/空串表示不限制。"""
    if not allowed_domains:
        return True
    if isinstance(allowed_domains, str):
        if not allowed_domains.strip():
            return True
        allowed_domains = [allowed_domains]
    domain = str(email or "").rsplit("@", 1)[-1].strip().lower().rstrip(".")
    for raw in allowed_domains:
        allowed = str(raw or "").strip().lower().lstrip("@").rstrip(".")
        if allowed and (domain == allowed or domain.endswith("." + allowed)):
            return True
    return False


def mask_email(email):
    """只保留首字符，域名也打码；用于 API 回显/审计，避免辅助枚举。"""
    email = str(email or "")
    local = email.split("@", 1)[0] if "@" in email else email
    return (local[:1] if local else "") + "***@***"


# ---------------------------------------------------------------------- TOTP
def new_totp_secret():
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_at(secret, counter):
    pad = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret + pad, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (code % 1000000)


def totp_code(secret, at=None):
    return _totp_at(secret, int((at or time.time()) // 30))


def totp_verify_counter(secret, code, window=1, at=None):
    """返回匹配的 TOTP counter；secret 损坏或码不匹配时返回 None。"""
    code = str(code or "").strip().replace(" ", "")
    if not CODE_RE.match(code) or not secret:
        return None
    counter = int((at or time.time()) // 30)
    for delta in range(-window, window + 1):
        try:
            candidate = _totp_at(secret, counter + delta)
        except (binascii.Error, ValueError, TypeError, struct.error):
            return None
        if hmac.compare_digest(candidate, code):
            return counter + delta
    return None


def totp_verify(secret, code, window=1, at=None):
    return totp_verify_counter(secret, code, window=window, at=at) is not None


def totp_uri(secret, email, issuer):
    label = "%s:%s" % (issuer, email)
    from urllib.parse import quote
    return "otpauth://totp/%s?secret=%s&issuer=%s&digits=6&period=30&algorithm=SHA1" % (
        quote(label), secret, quote(issuer))


# ------------------------------------------------------------------ TOTP 加密
TOTP_SECRET_PREFIX = "enc:v1:"
_TOTP_KEY_LOCK = threading.Lock()


def _totp_key_bytes(raw):
    material = raw if isinstance(raw, bytes) else str(raw).strip().encode("utf-8")
    return hashlib.sha256(b"wbportal-totp-master-key-v1:" + material).digest()


def totp_master_key(key_file=None, create=False):
    """加载独立主密钥：优先环境变量，其次独立密钥文件（不入库、不进备份）。"""
    env = str(os.environ.get("WB_PORTAL_TOTP_KEY") or "").strip()
    if env:
        return _totp_key_bytes(env)
    env_file = str(os.environ.get("WB_PORTAL_TOTP_KEY_FILE") or "").strip()
    path = env_file or (str(key_file) if key_file else "")
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
        if raw.strip():
            return _totp_key_bytes(raw)
    except OSError:
        pass
    if not create:
        return None
    with _TOTP_KEY_LOCK:
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
            if raw.strip():
                return _totp_key_bytes(raw)
        except OSError:
            pass
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        raw = os.urandom(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            # Windows CRT 文本模式会把随机字节 0x0A 改写成 0x0D 0x0A。
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            with open(path, "rb") as handle:
                raw = handle.read()
            return _totp_key_bytes(raw) if raw.strip() else None
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return _totp_key_bytes(raw)


def is_encrypted_totp_secret(value):
    return isinstance(value, str) and value.startswith(TOTP_SECRET_PREFIX)


def encrypt_totp_secret(value, key=None, key_file=None):
    """对 TOTP 密钥做带认证的流加密（HMAC-SHA256 派生流 + Encrypt-then-MAC）。"""
    if value in (None, ""):
        return ""
    text = str(value)
    if is_encrypted_totp_secret(text):
        return text
    if key is None:
        key = totp_master_key(key_file=key_file, create=True)
    if key is None:
        return text
    raw = text.encode("utf-8")
    nonce = os.urandom(16)
    enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
    mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        stream.extend(hmac.new(enc_key, nonce + struct.pack(">Q", counter),
                               hashlib.sha256).digest())
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii").rstrip("=")
    return TOTP_SECRET_PREFIX + encoded


def decrypt_totp_secret(value, key=None, key_file=None):
    """解密 TOTP 密钥；兼容旧明文值，认证失败/缺少密钥时返回空串。"""
    if not isinstance(value, str) or not value.startswith(TOTP_SECRET_PREFIX):
        return value if isinstance(value, str) else ""
    if key is None:
        key = totp_master_key(key_file=key_file, create=False)
    if key is None:
        return ""
    try:
        payload = value[len(TOTP_SECRET_PREFIX):]
        blob = base64.urlsafe_b64decode(payload + "=" * ((4 - len(payload) % 4) % 4))
        if len(blob) < 48:
            return ""
        nonce, ciphertext, tag = blob[:16], blob[16:-32], blob[-32:]
        mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
        expected = hmac.new(mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return ""
        enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
        stream = bytearray()
        counter = 0
        while len(stream) < len(ciphertext):
            stream.extend(hmac.new(enc_key, nonce + struct.pack(">Q", counter),
                                   hashlib.sha256).digest())
            counter += 1
        plain = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return plain.decode("utf-8")
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        return ""
