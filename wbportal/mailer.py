"""发信：SMTP（生产）/ file（开发时落到文件）/ console（只打日志）。

三种后端共用同一份中文模板。门户本身不存邮件内容，验证码只在有效期内存
在于数据库的散列里。
"""

import os
import re
import smtplib
import ssl
import tempfile
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

import wbportal.security as security


class MailError(Exception):
    pass


TEMPLATES = {
    "register_code": {
        "subject": "【{site}】注册验证码 {code}",
        "body": (
            "你好，\n\n"
            "你正在注册 {site}，验证码是：{code}\n"
            "验证码 {minutes} 分钟内有效，请勿转发给他人。\n\n"
            "如果这不是你本人的操作，请忽略这封邮件。\n"
        ),
    },
    "login_code": {
        "subject": "【{site}】登录验证码 {code}",
        "body": (
            "你好，\n\n"
            "你正在登录 {site}，验证码是：{code}\n"
            "验证码 {minutes} 分钟内有效，请勿转发给他人。\n\n"
            "如果这不是你本人的操作，请立即修改账号密码。\n"
        ),
    },
    "step_up_code": {
        "subject": "【{site}】敏感操作验证码 {code}",
        "body": (
            "你好，\n\n"
            "你正在 {site} 执行敏感操作：{action}。\n"
            "验证码是：{code}\n"
            "验证码 {minutes} 分钟内有效，且只能用于当前会话的本次操作。\n\n"
            "如果这不是你本人的操作，请立即修改账号密码并联系站点管理员。\n"
        ),
    },
    "already_registered": {
        "subject": "【{site}】这个邮箱已经注册过了",
        "body": (
            "你好，\n\n"
            "有人（可能是你）尝试用这个邮箱在 {site} 重新注册。\n"
            "该邮箱已有账号，所以本次没有创建新账号，也没有发送验证码。\n\n"
            "忘记密码请联系站点管理员重置；如果不是你本人操作，请忽略。\n"
        ),
    },
    "password_reset": {
        "subject": "【{site}】密码已重置",
        "body": (
            "你好，\n\n"
            "你的 {site} 账号密码已被管理员重置为临时密码，请用下面的密码登录后立即修改：\n\n"
            "{password}\n\n"
            "如果不是你本人要求的，请尽快联系管理员。\n"
        ),
    },
    "password_changed": {
        "subject": "【{site}】账号密码已修改",
        "body": (
            "你好，\n\n"
            "你的 {site} 账号密码刚刚被修改，所有旧会话已失效。\n"
            "如果这不是你本人的操作，请立即联系站点管理员。\n"
        ),
    },
    "totp_changed": {
        "subject": "【{site}】两步验证状态已变更",
        "body": (
            "你好，\n\n"
            "你的 {site} 账号两步验证刚刚被{action}。\n"
            "如果这不是你本人的操作，请立即修改密码并联系站点管理员。\n"
        ),
    },
    "key_changed": {
        "subject": "【{site}】API Key 安全提醒",
        "body": (
            "你好，\n\n"
            "你的 {site} 账号 API Key 刚刚发生变更：{action}。\n"
            "如果这不是你本人的操作，请立即修改密码并检查 Key 状态。\n"
        ),
    },
    "security_notice": {
        "subject": "【{site}】安全通知",
        "body": (
            "你好，\n\n"
            "{site} 账号安全通知：{detail}\n"
            "如果这不是你本人的操作，请立即修改密码并联系站点管理员。\n"
        ),
    },
}

_SIX_DIGIT_RE = re.compile(r"(?<![0-9])[0-9]{6}(?![0-9])")


def _mask_codes(text):
    """console 后端日志脱敏：六位数字验证码一律替换为星号。"""
    return _SIX_DIGIT_RE.sub("******", str(text or ""))


def _header_text(value):
    """移除邮件头中的 CR/LF，防止头注入。"""
    return re.sub(r"[\r\n]+", " ", str(value or "")).strip()


def render(template, **values):
    spec = TEMPLATES[template]
    return spec["subject"].format(**values), spec["body"].format(**values)


class Mailer(object):
    def __init__(self, cfg, log=None):
        self.cfg = cfg
        self.log = log or (lambda message, level="INFO": None)

    def send(self, to_email, subject, body):
        backend = self.cfg["smtp"]["backend"]
        if backend in ("console", "file"):
            allow_dev = (self.cfg.get("security") or {}).get("allow_console_otp") is True
            if not allow_dev:
                raise MailError(
                    "非 SMTP 发信后端（%s）会把验证码写入日志或本地文件；"
                    "仅允许在显式开发部署中设置 security.allow_console_otp=true" % backend)
        if backend == "console":
            self.log("mail(console) to=%s subject=%s\n%s" % (
                to_email, _mask_codes(subject), _mask_codes(body)), level="MAIL")
            return True
        if backend == "file":
            return self._write_file(to_email, subject, body)
        return self._send_smtp(to_email, subject, body)

    def send_template(self, to_email, template, **values):
        values.setdefault("site", self.cfg["site_name"])
        subject, body = render(template, **values)
        return self.send(to_email, subject, body)

    # ------------------------------------------------------------ 后端
    def _write_file(self, to_email, subject, body):
        directory = self.cfg["smtp"]["outbox_dir"]
        temp_path = None
        try:
            os.makedirs(directory, exist_ok=True)
            name = "%s-%s.txt" % (
                time.strftime("%Y%m%d-%H%M%S"),
                security.token_digest(to_email + subject)[:8])
            path = os.path.join(directory, name)
            # 以 0600 独占创建临时文件后原子替换，避免任何时刻出现宽松权限文件。
            fd, temp_path = tempfile.mkstemp(prefix=".mail-", suffix=".tmp", dir=directory)
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("To: %s\nSubject: %s\n\n%s\n" % (
                    _header_text(to_email), _header_text(subject), body))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, path)
            temp_path = None
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self.log("mail(file) to=%s -> %s" % (to_email, path), level="MAIL")
            return True
        except OSError as exc:
            raise MailError("写入本地发件目录失败：%s" % type(exc).__name__)
        finally:
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def _send_smtp(self, to_email, subject, body):
        smtp = self.cfg["smtp"]
        to_email = _header_text(to_email)
        subject = _header_text(subject)
        sender = _header_text(smtp.get("from_address") or "")
        from_name = _header_text(smtp.get("from_name") or self.cfg.get("site_name") or "")
        if smtp.get("tls") == "none" and (smtp.get("username") or smtp.get("password")):
            allow_insecure = (self.cfg.get("security") or {}).get("allow_insecure_smtp") is True
            if not allow_insecure:
                raise MailError(
                    "smtp.tls=none 且配置了认证凭据会明文传输密码；"
                    "请改用 ssl/starttls，或显式设置 security.allow_insecure_smtp=true")
        message = EmailMessage()
        message["To"] = to_email
        message["Subject"] = subject
        message["From"] = formataddr((from_name, sender))
        message["Date"] = formatdate(localtime=False)
        msg_domain = sender.rsplit("@", 1)[-1] if "@" in sender else None
        message["Message-ID"] = make_msgid(domain=msg_domain)
        message.set_content(body)
        last_exc = None
        for attempt in range(2):
            try:
                self._deliver_smtp(smtp, message, sender, to_email)
                return True
            except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused) as exc:
                last_exc = exc
                break
            except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(0.5)
        self.log("mail(smtp) failed to=%s: %s" % (to_email, last_exc), level="WARN")
        raise MailError("邮件发送失败，请稍后重试或联系管理员")

    def _deliver_smtp(self, smtp, message, sender, to_email):
        try:
            timeout = float(smtp.get("timeout_seconds") or 15)
        except (TypeError, ValueError):
            timeout = 15.0
        timeout = max(1.0, min(60.0, timeout))
        if smtp["tls"] == "ssl":
            context = ssl.create_default_context()
            client = smtplib.SMTP_SSL(smtp["host"], smtp["port"], timeout=timeout, context=context)
        else:
            client = smtplib.SMTP(smtp["host"], smtp["port"], timeout=timeout)
            client.ehlo()
            if smtp["tls"] == "starttls":
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
        try:
            if smtp.get("username"):
                client.login(smtp["username"], smtp.get("password") or "")
            client.send_message(message, from_addr=sender, to_addrs=[to_email])
        finally:
            try:
                client.quit()
            except Exception:
                client.close()
