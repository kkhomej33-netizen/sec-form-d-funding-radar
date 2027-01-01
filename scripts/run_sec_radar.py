#!/usr/bin/env python3
"""零依赖 SEC EDGAR Form D 融资监控 CLI 与 GitHub Action 引擎（仅使用 Python 3.11+ 标准库）。

双模架构设计：
1. Standalone Free Mode（默认，无需任何 API Key）：
   以符合 SEC EDGAR Fair Access 规范的自定义 User-Agent 与平滑限速策略，直连 SEC 官方最新 Form D
   Atom Feed 与对应 primary_doc.xml，解析公司名、CIK、融资金额（totalOfferingAmount / totalAmountSold）、
   Rule 506(b)/506(c) 豁免条款、行业组与高管列表，内置「过滤纯基金/LP，只留真实运营初创公司」与最低融资金额过滤。
2. Apify Pro Enrichment Mode（配置 APIFY_TOKEN 时自动激活）：
   同步调用云端 `kkhome/sec-edgar-funding-leads` 引擎，自动补全公司官网、公开业务邮箱、技术栈信号与
   跨运行 Named KVS 去重，统一输出 Markdown / JSON 报告并推送至 Slack / Discord / Feishu / DingTalk / Teams。
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any, Callable

# SEC 官方公开端点与合规默认配置
SEC_ATOM_URL_TEMPLATE = (
    "https://www.sec.gov/cgi-bin/browse-edgar"
    "?action=getcurrent&type=D&owner=include&count={count}&output=atom"
)
SEC_ARCHIVES_BASE = "https://www.sec.gov/Archives/edgar/data"
VALID_ATOM_COUNTS = (10, 20, 40, 80, 100)
DEFAULT_SEC_USER_AGENT = "SecFormDFundingRadar/1.0 (contact: github-actions@users.noreply.github.com)"
DEFAULT_MAX_RPS = 4.0  # 安全低于 SEC 10 req/s Fair Access 速率红线

# Apify 云端富化引擎配置（公开 Store 旗舰）
APIFY_ACTOR_SLUG = "kkhome~sec-edgar-funding-leads"
APIFY_ACTOR_STORE_URL = "https://apify.com/kkhome/sec-edgar-funding-leads"
APIFY_YC_ACTOR_URL = "https://apify.com/kkhome/yc-startup-founder-leads"
DEFAULT_APIFY_API_BASE = "https://api.apify.com/v2"

# 支持的 Webhook 通知通道枚举
SUPPORTED_WEBHOOK_PLATFORMS = ("slack", "discord", "feishu", "dingtalk", "teams", "generic")

# 可自动重试的瞬态 HTTP 状态码
RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503, 504}

# SEC Form D 联邦豁免代码与标准易读名称映射表
EXEMPTION_CODE_MAP: dict[str, str] = {
    "04": "Rule 504",
    "04.1": "Rule 504(b)(1)(i)",
    "04.2": "Rule 504(b)(1)(ii)",
    "04.3": "Rule 504(b)(1)(iii)",
    "05": "Rule 505",
    "06": "Rule 506",
    "06b": "Rule 506(b)",
    "06c": "Rule 506(c)",
    "46": "Section 4(a)(5)",
    "3c": "Section 3(c)",
    "3c.1": "Section 3(c)(1)",
    "3c.2": "Section 3(c)(2)",
    "3c.3": "Section 3(c)(3)",
    "3c.4": "Section 3(c)(4)",
    "3c.5": "Section 3(c)(5)",
    "3c.6": "Section 3(c)(6)",
    "3c.7": "Section 3(c)(7)",
    "3c.9": "Section 3(c)(9)",
    "3c.10": "Section 3(c)(10)",
    "3c.11": "Section 3(c)(11)",
    "3c.12": "Section 3(c)(12)",
    "3c.13": "Section 3(c)(13)",
    "3c.14": "Section 3(c)(14)",
}

# Form D 证券类型 XML 布尔标签映射
_SECURITY_TYPE_TAGS: tuple[tuple[str, str], ...] = (
    ("isEquityType", "Equity"),
    ("isDebtType", "Debt"),
    ("isOptionToAcquireType", "Option / Warrant / Right to Acquire"),
    ("isSecurityToBeAcquiredType", "Security to be Acquired"),
    ("isPooledInvestmentFundType", "Pooled Investment Fund Interests"),
    ("isTenantInCommonType", "Tenant-in-Common Securities"),
    ("isMineralPropertyType", "Mineral Property Securities"),
    ("isOtherType", "Other"),
)

_PLACEHOLDER_VALUES = {"n/a", "na", "none", "null", "-", "--", ".", "unknown"}

# 仅在 industryGroup 为空或 Other 时用于补充识别纯投资载体/SPV 的正则
_VEHICLE_NAME_RE = re.compile(
    r"(\b(?:spv|feeder fund|master fund|opportunity fund|ventures fund|capital fund|co-invest(?:ment)?)\b"
    r"|\b(?:fund|partners|ventures|capital|holdings)\b[^,\n]{0,24}\b(?:l\.?p\.?|l\.?l\.?p\.?)\b)",
    re.IGNORECASE,
)

# 默认单次 Webhook 告警最多展示的明细行数
MAX_WEBHOOK_ITEMS = 8

# 全局复用默认 TLS 上下文
_SSL_CONTEXT = ssl.create_default_context()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止 HTTP 重定向处理器，防止 Webhook 目标通过 301/302 跳转至内网触发 SSRF 绕过。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """覆盖父类重定向逻辑，遇到任意 3xx 跳转直接抛出异常阻断请求。"""
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"已拒绝不安全的 Webhook 重定向（HTTP {code} -> {newurl}）",
            headers,
            fp,
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=_SSL_CONTEXT),
    urllib.request.HTTPHandler(),
    _NoRedirectHandler(),
)


class RateLimiter:
    """同步平滑速率限制器，保证 SEC EDGAR 请求速率严格低于设定上限且无突发抖动。"""

    def __init__(self, max_rps: float = DEFAULT_MAX_RPS) -> None:
        # 强制将速率封顶在 8.0 req/s，始终为 SEC 10 req/s 规范预留安全余量
        self.max_rps = max(0.5, min(float(max_rps), 8.0))
        self._min_interval = 1.0 / self.max_rps
        self._next_allowed = 0.0

    def acquire(self) -> None:
        """等待至下一个允许发包的时间窗口。"""
        now = time.monotonic()
        if now < self._next_allowed:
            time.sleep(self._next_allowed - now)
            now = time.monotonic()
        self._next_allowed = now + self._min_interval


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    """将环境变量或命令行字符串安全解析为布尔值。"""
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "y", "on")


def _parse_int(raw: str | None, default: int = 0, *, minimum: int = 0, maximum: int = 10_000_000_000) -> int:
    """将字符串安全解析为指定区间内的整数。"""
    if raw is None or not str(raw).strip():
        return default
    cleaned = str(raw).strip().replace(",", "").replace("$", "")
    try:
        value = int(float(cleaned))
    except ValueError:
        return default
    return max(minimum, min(value, maximum))


def _parse_csv_list(raw: str | None) -> list[str]:
    """解析逗号、分号或换行分隔的字符串列表并保持去重顺序。"""
    if not raw:
        return []
    result: list[str] = []
    for part in re.split(r"[,;\n\r]+", str(raw)):
        item = part.strip()
        if item and item not in result:
            result.append(item)
    return result


def normalize_atom_count(requested: int) -> int:
    """将请求条数对齐为 SEC browse-edgar Atom Feed 允许的离散值（10/20/40/80/100），避免 HTTP 400。"""
    val = max(1, int(requested))
    for allowed in VALID_ATOM_COUNTS:
        if val <= allowed:
            return allowed
    return VALID_ATOM_COUNTS[-1]


# 校验 SEC Fair Access 联系邮箱与识别主体前缀的正则
_SEC_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def validate_sec_user_agent(user_agent: str) -> str:
    """校验并返回符合 SEC EDGAR Fair Access 规范的 User-Agent（必须同时包含应用/主体名与有效联系邮箱）。"""
    cleaned = (user_agent or "").strip()
    if not cleaned:
        raise ValueError(
            "SEC EDGAR 要求提供声明应用名与联系方式的自定义 User-Agent（如 'MyApp/1.0 (ops@example.com)'）。"
        )
    lower = cleaned.lower()
    if lower.startswith(("mozilla/", "curl/", "python-urllib", "python-requests", "wget/")):
        raise ValueError(
            "SEC EDGAR 禁止使用通用浏览器或默认脚本 User-Agent，请使用 'AppName/Version (email@domain.com)' 格式。"
        )
    email_match = _SEC_EMAIL_RE.search(cleaned)
    if not email_match:
        raise ValueError(
            "SEC EDGAR Fair Access 规范要求 User-Agent 必须包含有效联系邮箱，例如 'AcmeFundingRadar/1.0 (ops@acme.com)'。"
        )
    # 剥除邮箱及常见包裹符号后，必须保留明确的应用或主体名称前缀
    prefix_part = _SEC_EMAIL_RE.sub("", cleaned)
    prefix_part = re.sub(r"(?i)\bcontact\s*:", "", prefix_part)
    prefix_alpha = re.sub(r"[^A-Za-z0-9]", "", prefix_part)
    if len(prefix_alpha) < 2:
        raise ValueError(
            "SEC EDGAR User-Agent 除联系邮箱外，还需包含应用或组织名称前缀，例如 'AcmeFundingRadar/1.0 (ops@acme.com)'。"
        )
    if "users.noreply.github.com" in lower:
        print(
            "[WARN] 当前 SEC_USER_AGENT 使用了共享不可收信地址（users.noreply.github.com），"
            "生产或定时运行请务必配置您自己的真实可联系邮箱（如 'MyApp/1.0 (ops@yourdomain.com)'），以免触发 SEC 403。",
            file=sys.stderr,
        )
    return cleaned


def _parse_retry_after(raw: str | None) -> float:
    """安全解析 Retry-After 响应头秒数，防止异常值导致长时间挂起。"""
    if not raw:
        return 0.0
    try:
        secs = float(raw.strip())
        return max(0.5, min(secs, 15.0))
    except (TypeError, ValueError):
        return 0.0


def _decode_response_bytes(raw: bytes, content_encoding: str | None) -> bytes:
    """若响应体为 gzip 压缩格式则自动解压，否则原样返回字节流。"""
    enc = (content_encoding or "").lower()
    if "gzip" in enc or raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw)
        except OSError:
            return raw
    return raw


def http_request_with_retry(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
    max_retries: int = 3,
    rate_limiter: RateLimiter | None = None,
    allow_redirects: bool = True,
    max_bytes: int = 10_000_000,
) -> tuple[int, bytes]:
    """带限速、超时、自动解压与指数退避重试的纯标准库 HTTP 请求执行器。"""
    req_headers = dict(headers or {})
    req_headers.setdefault("Accept-Encoding", "gzip, deflate")

    last_error: Exception | None = None
    for attempt in range(max_retries + 1):
        if rate_limiter is not None:
            rate_limiter.acquire()
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        try:
            if allow_redirects:
                ctx = _SSL_CONTEXT if url.lower().startswith("https://") else None
                resp_ctx = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            else:
                resp_ctx = _NO_REDIRECT_OPENER.open(req, timeout=timeout)
            with resp_ctx as resp:
                raw = resp.read(max_bytes + 1)
                decoded = _decode_response_bytes(raw, resp.headers.get("Content-Encoding"))
                return int(resp.status), decoded[:max_bytes]
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            err_body = b""
            retry_after_header = exc.headers.get("Retry-After") if exc.headers else None
            try:
                err_body = exc.read(4096)
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if status in RETRYABLE_HTTP_STATUSES and attempt < max_retries:
                retry_after = _parse_retry_after(retry_after_header)
                backoff = min(15.0, retry_after if retry_after > 0 else 0.8 * (2**attempt))
                time.sleep(backoff)
                continue
            return status, err_body
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            last_error = exc
            if attempt < max_retries:
                time.sleep(min(10.0, 0.8 * (2**attempt)))
                continue
            raise RuntimeError(f"HTTP 请求失败（已重试 {max_retries} 次）: {exc}") from exc

    if last_error is not None:
        raise RuntimeError(f"HTTP 请求失败: {last_error}") from last_error
    return 0, b""


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """判定 IP 地址是否属于禁止访问的非公网范围（涵盖私网、回环、链路本地、云元数据、CGNAT 与 IPv4 映射）。"""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    # 显式拦截运营商级 NAT（RFC 6598: 100.64.0.0/10）
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def validate_webhook_url(
    url: str,
    *,
    resolve_dns: bool = True,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """严格 SSRF 护栏：强制 HTTPS、禁用凭据内嵌、拦截保留域名与全部非公网 IP（含 DNS 二次校验）。"""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Webhook URL 不能为空。")

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"出于安全规范，Webhook URL 必须使用 https:// 协议，当前为: {parsed.scheme or '空'}")

    if parsed.username or parsed.password:
        raise ValueError("Webhook URL 禁止包含内嵌用户名或密码凭据。")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Webhook URL 缺少合法主机名。")

    blocked_hosts = {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "instance-data",
    }
    if host in blocked_hosts or host.endswith((".local", ".internal", ".localhost", ".localdomain", ".arpa")):
        raise ValueError(f"Webhook URL 主机名不允许指向本地、保留或内网域名: {host}")

    # 校验 IP 字面量（含 IPv4 / IPv6）
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            raise ValueError(f"Webhook URL 不允许指向私网、回环、链路本地或非公网 IP: {host}")
        return cleaned

    # 对域名执行 DNS 解析二次检验，防止通过自建域名解析至 127.0.0.1 / 169.254.169.254 绕过 SSRF 防护
    if resolve_dns:
        port = parsed.port or 443
        try:
            addr_infos = resolver(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Webhook 域名 DNS 解析失败（{host}）: {exc}") from exc

        resolved_ips: list[str] = []
        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip_str = str(sockaddr[0]).split("%", 1)[0]
            resolved_ips.append(ip_str)
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise ValueError(f"Webhook 域名解析返回非法 IP 地址: {ip_str}") from exc
            if _is_disallowed_ip(ip_obj):
                raise ValueError(f"Webhook 域名 {host} 解析到受限非公网 IP（{ip_str}），已触发 SSRF 拦截。")

        if not resolved_ips:
            raise ValueError(f"Webhook 域名 {host} 未解析出任何可用 IP 地址。")

    return cleaned


def detect_webhook_platform(webhook_url: str, configured: str = "auto") -> str:
    """根据显式配置或 Webhook 域名自动识别目标群聊通道。"""
    override = (configured or "auto").strip().lower()
    if override == "lark":
        return "feishu"
    if override in ("ms-teams", "msteams", "microsoft_teams", "microsoft-teams"):
        return "teams"
    if override in SUPPORTED_WEBHOOK_PLATFORMS:
        return override

    host = (urllib.parse.urlparse(webhook_url).hostname or "").lower()
    if "slack.com" in host:
        return "slack"
    if "discord.com" in host or "discordapp.com" in host:
        return "discord"
    if "feishu.cn" in host or "larksuite.com" in host:
        return "feishu"
    if "dingtalk.com" in host:
        return "dingtalk"
    if (
        "webhook.office.com" in host
        or "office365.com" in host
        or "logic.azure.com" in host
        or "powerplatform.com" in host
    ):
        return "teams"
    return "generic"


def _strip_ns(tag: str) -> str:
    """去除 XML 元素标签的命名空间前缀，确保跨 Schema 版本解析稳定。"""
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find_child(elem: ET.Element | None, name: str) -> ET.Element | None:
    """按无命名空间标签名查找单个直接子节点。"""
    if elem is None:
        return None
    for child in elem:
        if _strip_ns(child.tag) == name:
            return child
    return None


def _find_children(elem: ET.Element | None, name: str) -> list[ET.Element]:
    """按无命名空间标签名查找全部匹配的直接子节点。"""
    if elem is None:
        return []
    return [child for child in elem if _strip_ns(child.tag) == name]


def _xml_text(elem: ET.Element | None, *path: str) -> str | None:
    """沿标签路径安全读取文本并规范化空白字符。"""
    cur = elem
    for segment in path:
        cur = _find_child(cur, segment)
        if cur is None:
            return None
    if cur.text is None:
        return None
    cleaned = " ".join(cur.text.strip().split())
    return cleaned or None


def _parse_xml_bytes_or_str(raw: bytes | str) -> ET.Element:
    """兼容 ISO-8859-1 与 UTF-8 编码声明，安全解析 XML 字节流或字符串。"""
    if isinstance(raw, bytes):
        return ET.fromstring(raw)
    # 若字符串头部携带非 UTF-8 编码声明，先移除 encoding 属性以免 ElementTree 拒绝 str 解析
    sanitized = re.sub(
        r'^(<\?xml\b[^>]*?)\s+encoding=["\'][^"\']+["\']([^>]*?\?>)',
        r"\1\2",
        raw.lstrip("\ufeff").strip(),
        count=1,
        flags=re.IGNORECASE,
    )
    return ET.fromstring(sanitized)


def _parse_xml_bool(val: str | None) -> bool:
    """安全解析 XML 布尔文本。"""
    return (val or "").strip().lower() in ("true", "1", "yes", "y")


def _parse_amount(val: str | None) -> tuple[int | float | None, bool]:
    """解析 Form D 金额字段，返回 (金额数值或 None, 是否标注为 Indefinite)。"""
    if not val:
        return None, False
    cleaned = val.strip()
    if cleaned.lower() == "indefinite":
        return None, True
    cleaned = cleaned.replace(",", "").replace("$", "").strip()
    try:
        num = float(cleaned)
    except ValueError:
        return None, False
    if num.is_integer():
        return int(num), False
    return round(num, 2), False


def _parse_opt_int(val: str | None) -> int | None:
    """安全解析可选整数字段。"""
    if not val:
        return None
    cleaned = val.strip().replace(",", "")
    try:
        return int(float(cleaned))
    except ValueError:
        return None


def format_cik_10(raw_cik: str | int | None) -> str:
    """将任意格式 CIK 标准化为 10 位前导补零字符串。"""
    digits = re.sub(r"\D", "", str(raw_cik or ""))
    return digits.zfill(10) if digits else ""


def normalize_exemption_label(code: str) -> str:
    """将 SEC 原始豁免代码（如 06b / 06c / 3C.7）映射为标准可读标签。"""
    key = (code or "").strip().lower()
    if not key:
        return ""
    return EXEMPTION_CODE_MAP.get(key, code.strip())


def parse_sec_atom_feed(raw_xml: bytes | str) -> list[dict[str, Any]]:
    """解析 SEC EDGAR 官方 Form D Atom Feed，输出标准化申报索引条目列表。"""
    if not raw_xml:
        return []
    try:
        root = _parse_xml_bytes_or_str(raw_xml)
    except ET.ParseError:
        return []

    entries: list[dict[str, Any]] = []
    for entry in _find_children(root, "entry"):
        title = _xml_text(entry, "title") or ""
        updated = _xml_text(entry, "updated") or ""
        entry_id = _xml_text(entry, "id") or ""
        summary_raw = _xml_text(entry, "summary") or ""
        summary_text = html.unescape(re.sub(r"<[^>]+>", " ", summary_raw))
        summary_text = " ".join(summary_text.split())

        # 读取 <category term="D"/> 或从标题前缀推断申报类型
        cat_node = _find_child(entry, "category")
        form_type = (cat_node.attrib.get("term") if cat_node is not None else "") or ""
        if not form_type and " - " in title:
            form_type = title.split(" - ", 1)[0].strip()
        form_type = form_type.strip().upper() or "D"

        # 读取 <link href="...index.htm"/>
        index_url = ""
        for link_node in _find_children(entry, "link"):
            href = (link_node.attrib.get("href") or "").strip()
            if href:
                index_url = urllib.parse.urljoin("https://www.sec.gov", href)
                break

        # 提取 Accession Number（优先 summary，再回退 urn id 与路径）
        acc_match = re.search(r"AccNo:\s*([0-9]{10}-[0-9]{2}-[0-9]{6})", summary_text, re.IGNORECASE)
        if not acc_match:
            acc_match = re.search(r"accession-number=([0-9]{10}-[0-9]{2}-[0-9]{6})", entry_id, re.IGNORECASE)
        if not acc_match:
            acc_match = re.search(r"([0-9]{10}-[0-9]{2}-[0-9]{6})", index_url)
        accession_number = acc_match.group(1) if acc_match else ""

        # 提取申报日期
        filed_match = re.search(r"Filed:\s*(\d{4}-\d{2}-\d{2})", summary_text, re.IGNORECASE)
        filing_date = filed_match.group(1) if filed_match else (updated[:10] if len(updated) >= 10 else "")

        # 从标题 `D - Company Name (0001234567) (Filer)` 提取公司名与 CIK
        cik_match = re.search(r"\((\d{4,10})\)", title)
        cik_from_url = re.search(r"/Archives/edgar/data/(\d+)/", index_url)
        cik_10 = format_cik_10(cik_match.group(1) if cik_match else (cik_from_url.group(1) if cik_from_url else ""))

        company_name = title
        if " - " in company_name:
            company_name = company_name.split(" - ", 1)[1]
        company_name = re.sub(r"\s*\(\d{4,10}\).*$", "", company_name).strip()

        # 构造目录基址、primary_doc.xml URL 及人类可读渲染页 URL
        dir_url = ""
        if index_url:
            dir_url = index_url.rsplit("/", 1)[0]
        elif cik_10 and accession_number:
            dir_url = f"{SEC_ARCHIVES_BASE}/{int(cik_10)}/{accession_number.replace('-', '')}"

        primary_xml_url = f"{dir_url}/primary_doc.xml" if dir_url else ""
        human_filing_url = f"{dir_url}/xslFormDX01/primary_doc.xml" if dir_url else index_url

        has_section_3c_hint = bool(re.search(r"\bItem\s*3C\b|Section\s*3\(c\)", summary_text, re.IGNORECASE))

        if not accession_number and not primary_xml_url:
            continue

        entries.append(
            {
                "formType": form_type,
                "isAmendment": form_type.endswith("/A"),
                "companyName": company_name,
                "cik": cik_10,
                "accessionNumber": accession_number,
                "filingDate": filing_date,
                "updatedAt": updated,
                "indexUrl": index_url,
                "directoryUrl": dir_url,
                "xmlUrl": primary_xml_url,
                "filingUrl": human_filing_url or index_url,
                "hasSection3cHint": has_section_3c_hint,
            }
        )
    return entries


def is_pooled_investment_fund(
    *,
    company_name: str,
    industry_group: str | None,
    investment_fund_type: str | None,
    securities_offered: list[str],
    exemption_codes: list[str],
) -> bool:
    """判定发行人是否为纯投资基金/LP/SPV载体（精准识别私募基金同时避免误杀实体创业公司）。"""
    if industry_group and "pooled investment fund" in industry_group.lower():
        return True
    if investment_fund_type and investment_fund_type.strip():
        return True
    if "Pooled Investment Fund Interests" in securities_offered:
        return True
    if any(code.strip().lower().startswith("3c") for code in exemption_codes):
        return True
    # 仅在未归类到明确实体行业时，对显式 SPV / Fund LP 命名载体做补充拦截
    ind_norm = (industry_group or "").strip().lower()
    if ind_norm in ("", "other", "other banking and financial services") and _VEHICLE_NAME_RE.search(company_name or ""):
        return True
    return False


def parse_form_d_xml(
    xml_content: bytes | str,
    *,
    accession_number: str = "",
    filing_date: str | None = None,
    xml_url: str = "",
    filing_url: str = "",
) -> dict[str, Any] | None:
    """解析 SEC Form D 官方 primary_doc.xml，返回统一结构化融资线索字典。"""
    if not xml_content:
        return None
    if isinstance(xml_content, bytes):
        if b"<edgarSubmission" not in xml_content:
            return None
    elif "<edgarSubmission" not in xml_content:
        return None

    try:
        root = _parse_xml_bytes_or_str(xml_content)
    except ET.ParseError:
        return None

    issuer = _find_child(root, "primaryIssuer")
    offering = _find_child(root, "offeringData")
    if issuer is None:
        return None

    submission_type = (_xml_text(root, "submissionType") or "D").upper()
    schema_version = _xml_text(root, "schemaVersion")
    cik_10 = format_cik_10(_xml_text(issuer, "cik"))
    company_name = _xml_text(issuer, "entityName") or ""
    if not company_name:
        return None

    # 发行人基础信息与地址
    addr = _find_child(issuer, "issuerAddress")
    street1 = _xml_text(addr, "street1")
    street2 = _xml_text(addr, "street2")
    street_full = ", ".join(p for p in (street1, street2) if p) or None
    city = _xml_text(addr, "city")
    state = _xml_text(addr, "stateOrCountry")
    state_desc = _xml_text(addr, "stateOrCountryDescription")
    zip_code = _xml_text(addr, "zipCode")
    phone = _xml_text(issuer, "issuerPhoneNumber")
    jurisdiction = _xml_text(issuer, "jurisdictionOfInc")
    entity_type = _xml_text(issuer, "entityType") or _xml_text(issuer, "entityTypeOtherDesc")

    year_node = _find_child(issuer, "yearOfInc")
    year_of_inc = _parse_opt_int(_xml_text(year_node, "value"))

    # 解析高管与董事名单（relatedPersonsList）
    related_persons: list[dict[str, Any]] = []
    executive_names: list[str] = []
    rp_list = _find_child(root, "relatedPersonsList")
    for rp in _find_children(rp_list, "relatedPersonInfo"):
        name_node = _find_child(rp, "relatedPersonName")
        parts = [
            _xml_text(name_node, "firstName"),
            _xml_text(name_node, "middleName"),
            _xml_text(name_node, "lastName"),
        ]
        clean_parts = [p for p in parts if p and p.lower() not in _PLACEHOLDER_VALUES]
        full_name = " ".join(clean_parts).strip()
        if not full_name:
            continue

        rel_node = _find_child(rp, "relatedPersonRelationshipList")
        relationships = [
            val for r in _find_children(rel_node, "relationship") if (val := _xml_text(r))
        ]
        clarification = _xml_text(rp, "relationshipClarification")
        rp_addr = _find_child(rp, "relatedPersonAddress")
        related_persons.append(
            {
                "name": full_name,
                "relationships": relationships,
                "titleClarification": clarification,
                "city": _xml_text(rp_addr, "city"),
                "state": _xml_text(rp_addr, "stateOrCountry"),
            }
        )
        if full_name not in executive_names:
            executive_names.append(full_name)

    # 行业组、私募基金类型与营收区间
    ind_node = _find_child(offering, "industryGroup")
    industry_group = _xml_text(ind_node, "industryGroupType")
    fund_info = _find_child(ind_node, "investmentFundInfo")
    investment_fund_type = _xml_text(fund_info, "investmentFundType")

    size_node = _find_child(offering, "issuerSize")
    revenue_range = _xml_text(size_node, "revenueRange") or _xml_text(size_node, "aggregateNetAssetValueRange")

    # 联邦豁免条款（Rule 506(b) / 506(c) / Section 3(c) 等）
    ex_node = _find_child(offering, "federalExemptionsExclusions")
    exemption_codes: list[str] = []
    exemptions: list[str] = []
    for item in _find_children(ex_node, "item"):
        code = _xml_text(item)
        if code:
            exemption_codes.append(code)
            label = normalize_exemption_label(code)
            if label and label not in exemptions:
                exemptions.append(label)

    # 申报类型、首售日期与发行证券类别
    tof = _find_child(offering, "typeOfFiling")
    is_amendment = _parse_xml_bool(_xml_text(tof, "newOrAmendment", "isAmendment")) or submission_type == "D/A"
    date_of_first_sale = _xml_text(tof, "dateOfFirstSale", "value")
    sale_yet_to_occur = _parse_xml_bool(_xml_text(tof, "dateOfFirstSale", "yetToOccur"))

    sec_node = _find_child(offering, "typesOfSecuritiesOffered")
    securities_offered: list[str] = []
    for tag_name, label in _SECURITY_TYPE_TAGS:
        if _parse_xml_bool(_xml_text(sec_node, tag_name)):
            securities_offered.append(label)

    # 融资金额指标
    amounts_node = _find_child(offering, "offeringSalesAmounts")
    total_offering, is_indefinite = _parse_amount(_xml_text(amounts_node, "totalOfferingAmount"))
    total_sold, _ = _parse_amount(_xml_text(amounts_node, "totalAmountSold"))
    total_remaining, rem_indef = _parse_amount(_xml_text(amounts_node, "totalRemaining"))
    is_indefinite = is_indefinite or rem_indef
    min_investment, _ = _parse_amount(_xml_text(offering, "minimumInvestmentAccepted"))

    # 投资人与签署人信息
    inv_node = _find_child(offering, "investors")
    has_non_accredited = _parse_xml_bool(_xml_text(inv_node, "hasNonAccreditedInvestors"))
    total_investors = _parse_opt_int(_xml_text(inv_node, "totalNumberAlreadyInvested"))

    sig_node = _find_child(_find_child(offering, "signatureBlock"), "signature")
    signer_name = _xml_text(sig_node, "nameOfSigner")
    signer_title = _xml_text(sig_node, "signatureTitle")
    signature_date = _xml_text(sig_node, "signatureDate")

    pooled_flag = is_pooled_investment_fund(
        company_name=company_name,
        industry_group=industry_group,
        investment_fund_type=investment_fund_type,
        securities_offered=securities_offered,
        exemption_codes=exemption_codes,
    )

    return {
        "source": "sec_edgar_standalone",
        "accessionNumber": accession_number,
        "formType": submission_type,
        "isAmendment": is_amendment,
        "schemaVersion": schema_version,
        "cik": cik_10,
        "companyName": company_name,
        "entityType": entity_type,
        "yearOfIncorporation": year_of_inc,
        "jurisdictionOfInc": jurisdiction,
        "industryGroup": industry_group,
        "investmentFundType": investment_fund_type,
        "isPooledInvestmentFund": pooled_flag,
        "revenueRange": revenue_range,
        "totalOfferingAmount": total_offering,
        "totalAmountSold": total_sold,
        "totalRemaining": total_remaining,
        "isIndefiniteOffering": is_indefinite,
        "minimumInvestmentAccepted": min_investment,
        "totalInvestorsCount": total_investors,
        "hasNonAccreditedInvestors": has_non_accredited,
        "filingDate": filing_date or signature_date,
        "dateOfFirstSale": date_of_first_sale,
        "saleYetToOccur": sale_yet_to_occur,
        "exemptions": exemptions,
        "exemptionCodes": exemption_codes,
        "securitiesOffered": securities_offered,
        "streetAddress": street_full,
        "city": city,
        "state": state,
        "stateDescription": state_desc,
        "zipCode": zip_code,
        "businessPhone": phone,
        "relatedPersons": related_persons,
        "executiveNames": executive_names,
        "signerName": signer_name,
        "signerTitle": signer_title,
        "filingUrl": filing_url or xml_url,
        "xmlUrl": xml_url,
        # 官网富化字段（Standalone 模式留空，Apify Pro 模式自动填充）
        "companyWebsite": None,
        "contactEmails": [],
        "techSignals": [],
        "socialLinks": {},
    }


def _effective_offering_amount(record: dict[str, Any]) -> int | float | None:
    """获取用于阈值过滤与统计的有效融资金额（优先 totalOfferingAmount，若为 Indefinite 则回退 totalAmountSold）。"""
    amt = record.get("totalOfferingAmount")
    if amt is not None:
        return amt
    return record.get("totalAmountSold")


def _exemption_matches(record_exemptions: list[str], record_codes: list[str], wanted: list[str]) -> bool:
    """判断申报豁免条款是否匹配用户过滤条件（兼容 506(b) / 06b / 506c 等写法）。"""
    if not wanted:
        return True
    haystack = {str(x).lower().replace(" ", "") for x in (record_exemptions + record_codes) if x}
    for w in wanted:
        norm = w.strip().lower().replace(" ", "")
        if not norm:
            continue
        if any(norm in h or h in norm for h in haystack):
            return True
    return False


def matches_filters(
    record: dict[str, Any],
    *,
    exclude_pooled_funds: bool = True,
    include_amendments: bool = False,
    min_offering_amount: int = 0,
    max_offering_amount: int = 0,
    states: list[str] | None = None,
    industry_groups: list[str] | None = None,
    exemptions: list[str] | None = None,
    search_query: str = "",
) -> bool:
    """按照基金过滤、金额区间、州、行业组、豁免条款与关键词条件对单条 Form D 记录进行精确筛选。"""
    if not include_amendments and record.get("isAmendment"):
        return False

    if exclude_pooled_funds and record.get("isPooledInvestmentFund"):
        return False

    eff_amount = _effective_offering_amount(record)
    if min_offering_amount > 0:
        if eff_amount is None or eff_amount < min_offering_amount:
            return False
    if max_offering_amount > 0:
        if eff_amount is None or eff_amount > max_offering_amount:
            return False

    if states:
        wanted_states = {s.strip().upper() for s in states if s.strip()}
        rec_state = str(record.get("state") or "").strip().upper()
        rec_desc = str(record.get("stateDescription") or "").strip().upper()
        if rec_state not in wanted_states and rec_desc not in wanted_states:
            return False

    if industry_groups:
        ind_text = " ".join(
            str(p) for p in (record.get("industryGroup"), record.get("investmentFundType")) if p
        ).lower()
        if not any(f.strip().lower() in ind_text for f in industry_groups if f.strip()):
            return False

    if exemptions:
        if not _exemption_matches(
            list(record.get("exemptions") or []),
            list(record.get("exemptionCodes") or []),
            exemptions,
        ):
            return False

    if search_query and search_query.strip():
        q = search_query.strip().lower()
        searchable = " ".join(
            [
                str(record.get("companyName") or ""),
                str(record.get("industryGroup") or ""),
                str(record.get("city") or ""),
                str(record.get("state") or ""),
                " ".join(str(n) for n in (record.get("executiveNames") or [])),
            ]
        ).lower()
        if q not in searchable:
            return False

    return True


def _discover_xml_from_directory_index(
    directory_url: str,
    *,
    headers: dict[str, str],
    rate_limiter: RateLimiter,
    timeout: float,
) -> str:
    """当 primary_doc.xml 返回 404 时，通过 SEC 目录 index.json 自动定位真实 XML 文件名。"""
    if not directory_url:
        return ""
    status, body = http_request_with_retry(
        f"{directory_url}/index.json",
        headers=headers,
        timeout=timeout,
        max_retries=1,
        rate_limiter=rate_limiter,
    )
    if status != 200 or not body:
        return ""
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return ""
    items = (data.get("directory") or {}).get("item") or []
    for item in items:
        name = str((item or {}).get("name") or "")
        lower = name.lower()
        if lower.endswith(".xml") and lower not in ("filingsummary.xml", "metalinks.xml") and not re.match(r"^r\d+\.xml$", lower):
            return f"{directory_url}/{name}"
    return ""


def fetch_standalone_sec_leads(
    *,
    user_agent: str = DEFAULT_SEC_USER_AGENT,
    atom_count: int = 40,
    limit: int = 20,
    exclude_pooled_funds: bool = True,
    include_amendments: bool = False,
    min_offering_amount: int = 0,
    max_offering_amount: int = 0,
    states: list[str] | None = None,
    industry_groups: list[str] | None = None,
    exemptions: list[str] | None = None,
    search_query: str = "",
    seen_accessions: set[str] | None = None,
    max_rps: float = DEFAULT_MAX_RPS,
    timeout: float = 20.0,
    atom_url_override: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Standalone 免费模式：直连官方 SEC EDGAR Atom Feed 与 primary_doc.xml 抓取并过滤融资线索。"""
    clean_ua = validate_sec_user_agent(user_agent)
    limiter = RateLimiter(max_rps=max_rps)
    headers = {
        "User-Agent": clean_ua,
        "Accept": "application/atom+xml, application/xml, text/xml, application/json, */*",
    }

    aligned_count = normalize_atom_count(atom_count)
    atom_url = atom_url_override or SEC_ATOM_URL_TEMPLATE.format(count=aligned_count)
    status, atom_bytes = http_request_with_retry(
        atom_url,
        headers=headers,
        timeout=timeout,
        max_retries=3,
        rate_limiter=limiter,
    )
    if status != 200 or not atom_bytes:
        raise RuntimeError(f"SEC EDGAR Atom Feed 请求失败（HTTP {status}），请检查网络或 User-Agent 合规性。")

    entries = parse_sec_atom_feed(atom_bytes)
    already_seen = set(seen_accessions or set())

    matched: list[dict[str, Any]] = []
    stats = {
        "atomEntriesFetched": len(entries),
        "xmlFetchedCount": 0,
        "skippedPreFilter": 0,
        "skippedSeen": 0,
        "filteredOut": 0,
        "xmlFailed": 0,
    }

    target_limit = max(1, int(limit))
    for entry in entries:
        if len(matched) >= target_limit:
            break

        acc = entry.get("accessionNumber") or ""
        if acc and acc in already_seen:
            stats["skippedSeen"] += 1
            continue

        # 利用 Atom 索引字段提前剪枝，减少对 SEC 的不必要 XML 请求
        if not include_amendments and entry.get("isAmendment"):
            stats["skippedPreFilter"] += 1
            continue
        if exclude_pooled_funds and entry.get("hasSection3cHint"):
            stats["skippedPreFilter"] += 1
            continue

        xml_url = entry.get("xmlUrl") or ""
        if not xml_url:
            stats["xmlFailed"] += 1
            continue

        xml_status, xml_bytes = http_request_with_retry(
            xml_url,
            headers=headers,
            timeout=timeout,
            max_retries=2,
            rate_limiter=limiter,
        )
        # 若默认 primary_doc.xml 不存在，自动回退查询目录 index.json 定位实际 XML
        if xml_status == 404 and entry.get("directoryUrl"):
            alt_url = _discover_xml_from_directory_index(
                entry["directoryUrl"],
                headers=headers,
                rate_limiter=limiter,
                timeout=timeout,
            )
            if alt_url:
                xml_url = alt_url
                xml_status, xml_bytes = http_request_with_retry(
                    xml_url,
                    headers=headers,
                    timeout=timeout,
                    max_retries=2,
                    rate_limiter=limiter,
                )

        if xml_status != 200 or not xml_bytes:
            stats["xmlFailed"] += 1
            continue

        stats["xmlFetchedCount"] += 1
        parsed = parse_form_d_xml(
            xml_bytes,
            accession_number=acc,
            filing_date=entry.get("filingDate"),
            xml_url=xml_url,
            filing_url=entry.get("filingUrl") or entry.get("indexUrl") or xml_url,
        )
        if parsed is None:
            stats["xmlFailed"] += 1
            continue

        if acc:
            already_seen.add(acc)

        if matches_filters(
            parsed,
            exclude_pooled_funds=exclude_pooled_funds,
            include_amendments=include_amendments,
            min_offering_amount=min_offering_amount,
            max_offering_amount=max_offering_amount,
            states=states,
            industry_groups=industry_groups,
            exemptions=exemptions,
            search_query=search_query,
        ):
            matched.append(parsed)
        else:
            stats["filteredOut"] += 1

    return matched, stats


def build_apify_actor_payload(
    *,
    search_query: str = "",
    days_back: int = 14,
    include_amendments: bool = False,
    min_offering_amount: int = 0,
    max_offering_amount: int = 0,
    industry_groups: list[str] | None = None,
    exclude_pooled_funds: bool = True,
    states: list[str] | None = None,
    exemptions: list[str] | None = None,
    enrich_company_website: bool = True,
    skip_previous_filings: bool = True,
    dedup_list_name: str = "daily-sec-funding-radar",
    max_results: int = 20,
) -> dict[str, Any]:
    """构造与 `kkhome/sec-edgar-funding-leads` 输入 Schema 100% 对齐的云端富化载荷。"""
    clean_dedup = re.sub(r"[^A-Za-z0-9_-]", "_", (dedup_list_name or "daily-sec-funding-radar").strip())[:64]
    return {
        "mode": "form_d_leads",
        "searchQuery": (search_query or "").strip(),
        "daysBack": max(0, min(int(days_back), 365)),
        "includeAmendments": bool(include_amendments),
        "minOfferingAmount": max(0, int(min_offering_amount)),
        "maxOfferingAmount": max(0, int(max_offering_amount)),
        "industryGroups": [g.strip() for g in (industry_groups or []) if g.strip()],
        "excludePooledFunds": bool(exclude_pooled_funds),
        "states": [s.strip().upper() for s in (states or []) if s.strip()],
        "exemptions": [e.strip() for e in (exemptions or []) if e.strip()],
        "enrichCompanyWebsite": bool(enrich_company_website),
        "skipPreviousFilings": bool(skip_previous_filings),
        "dedupListName": clean_dedup or "daily-sec-funding-radar",
        "maxResults": max(1, min(int(max_results), 10000)),
    }


def _normalize_apify_lead(item: dict[str, Any]) -> dict[str, Any]:
    """将 Apify 云端返回的 Form D 富化记录归一化为统一结构，便于渲染与告警复用。"""
    normalized = dict(item)
    normalized["source"] = "apify_sec_edgar_pro"
    normalized.setdefault("accessionNumber", str(item.get("filingUid") or ""))
    normalized.setdefault("companyName", "")
    normalized.setdefault("cik", format_cik_10(item.get("cik")))
    normalized.setdefault("exemptions", [])
    normalized.setdefault("exemptionCodes", [])
    normalized.setdefault("executiveNames", [])
    normalized.setdefault("contactEmails", [])
    normalized.setdefault("techSignals", [])
    normalized.setdefault("socialLinks", {})
    return normalized


def fetch_apify_enriched_leads(
    *,
    apify_token: str,
    actor_payload: dict[str, Any],
    api_base: str = DEFAULT_APIFY_API_BASE,
    timeout: float = 180.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Apify Pro 富化模式：调用 `kkhome/sec-edgar-funding-leads` 获取官网、公开邮箱、技术栈与跨运行去重线索。"""
    token = (apify_token or "").strip()
    if not token:
        raise ValueError("启用 Apify Pro 富化模式需要配置 APIFY_TOKEN。")

    base = (api_base or DEFAULT_APIFY_API_BASE).rstrip("/")
    qs = urllib.parse.urlencode({"memory": 256, "timeout": int(max(30, timeout))})
    url = f"{base}/acts/{APIFY_ACTOR_SLUG}/run-sync-get-dataset-items?{qs}"

    body_bytes = json.dumps(actor_payload, ensure_ascii=False).encode("utf-8")
    status, resp_bytes = http_request_with_retry(
        url,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "sec-form-d-funding-radar/1.0",
        },
        body=body_bytes,
        timeout=timeout + 15.0,
        max_retries=2,
        allow_redirects=True,
        max_bytes=25_000_000,
    )
    if status not in (200, 201):
        err_preview = resp_bytes.decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"Apify Actor 调用失败（HTTP {status}）: {err_preview}")

    raw_text = resp_bytes.decode("utf-8", errors="replace").strip()
    parsed = json.loads(raw_text) if raw_text else []
    if not isinstance(parsed, list):
        raise RuntimeError("Apify 数据集返回格式异常，预期为 JSON 数组。")

    leads = [_normalize_apify_lead(item) for item in parsed if isinstance(item, dict) and item.get("companyName")]
    enriched_emails = sum(1 for item in leads if item.get("contactEmails"))
    enriched_websites = sum(1 for item in leads if item.get("companyWebsite"))
    stats = {
        "apifyRawItems": len(parsed),
        "enrichedWebsiteCount": enriched_websites,
        "enrichedEmailCount": enriched_emails,
    }
    return leads, stats


def resolve_execution_mode(configured_mode: str, apify_token: str) -> str:
    """根据用户显式模式与 APIFY_TOKEN 自动决策运行模式（standalone 免费模式 / apify 云端富化模式）。"""
    mode = (configured_mode or "auto").strip().lower()
    has_token = bool((apify_token or "").strip())
    if mode == "standalone":
        return "standalone"
    if mode == "apify":
        if not has_token:
            raise ValueError("已显式指定 mode=apify，但未提供 APIFY_TOKEN。如需免密运行请切换为 standalone 或 auto。")
        return "apify"
    return "apify" if has_token else "standalone"


def format_usd(amount: int | float | None, *, indefinite: bool = False) -> str:
    """将美元金额格式化为易读千分位/缩写文本（例如 $12.5M / $850K / Indefinite）。"""
    if amount is None:
        return "Indefinite" if indefinite else "Undisclosed"
    val = float(amount)
    if val >= 1_000_000_000:
        return f"${val / 1_000_000_000:.2f}B"
    if val >= 1_000_000:
        return f"${val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"${val / 1_000:.0f}K"
    return f"${int(val):,}"


def summarize_leads(leads: list[dict[str, Any]], *, mode: str, stats: dict[str, Any] | None = None) -> dict[str, Any]:
    """聚合本轮命中的 Form D 融资线索统计指标（总额、州分布、行业分布、豁免分布与富化覆盖率）。"""
    state_counter: Counter[str] = Counter()
    industry_counter: Counter[str] = Counter()
    exemption_counter: Counter[str] = Counter()
    total_offering_usd = 0.0
    total_sold_usd = 0.0
    emails_found = 0
    websites_found = 0

    for lead in leads:
        if lead.get("state"):
            state_counter[str(lead["state"]).upper()] += 1
        if lead.get("industryGroup"):
            industry_counter[str(lead["industryGroup"])] += 1
        for ex in lead.get("exemptions") or []:
            exemption_counter[str(ex)] += 1
        eff = _effective_offering_amount(lead)
        if isinstance(eff, (int, float)):
            total_offering_usd += float(eff)
        sold = lead.get("totalAmountSold")
        if isinstance(sold, (int, float)):
            total_sold_usd += float(sold)
        if lead.get("contactEmails"):
            emails_found += 1
        if lead.get("companyWebsite"):
            websites_found += 1

    # 按有效融资金额降序排列，高客单大额融资排在最前
    sorted_leads = sorted(
        leads,
        key=lambda item: (
            -(float(_effective_offering_amount(item)) if _effective_offering_amount(item) is not None else -1.0),
            str(item.get("filingDate") or ""),
            str(item.get("companyName") or ""),
        ),
    )

    return {
        "mode": mode,
        "generatedAtUtc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "leadsCount": len(sorted_leads),
        "totalOfferingUsd": int(round(total_offering_usd)),
        "totalSoldUsd": int(round(total_sold_usd)),
        "websitesFound": websites_found,
        "emailsFound": emails_found,
        "byState": dict(state_counter.most_common(6)),
        "byIndustry": dict(industry_counter.most_common(6)),
        "byExemption": dict(exemption_counter.most_common(6)),
        "stats": stats or {},
        "leads": sorted_leads,
    }


def _format_lead_headline(lead: dict[str, Any]) -> str:
    """构造单条融资线索的紧凑摘要行，兼容 Standalone 与 Apify 富化扩展字段。"""
    company = str(lead.get("companyName") or "Unknown Issuer")
    offering = format_usd(lead.get("totalOfferingAmount"), indefinite=bool(lead.get("isIndefiniteOffering")))
    sold = lead.get("totalAmountSold")
    sold_str = f" (Sold {format_usd(sold)})" if sold not in (None, 0) else ""
    loc_parts = [str(p) for p in (lead.get("city"), lead.get("state")) if p]
    location = ", ".join(loc_parts) or "US"
    industry = str(lead.get("industryGroup") or "Operating Startup")
    exemptions = ", ".join(str(e) for e in (lead.get("exemptions") or [])[:2]) or "Reg D"
    execs = ", ".join(str(n) for n in (lead.get("executiveNames") or [])[:2])
    exec_part = f" · Execs: {execs}" if execs else ""

    enrichment_bits: list[str] = []
    if lead.get("companyWebsite"):
        enrichment_bits.append(str(lead["companyWebsite"]))
    if lead.get("contactEmails"):
        enrichment_bits.append(", ".join(str(e) for e in lead["contactEmails"][:2]))
    if lead.get("techSignals"):
        enrichment_bits.append("Tech: " + ", ".join(str(t) for t in lead["techSignals"][:3]))
    enrich_part = f" | {' · '.join(enrichment_bits)}" if enrichment_bits else ""

    return f"**{company}** — {offering}{sold_str} · {industry} · {location} · [{exemptions}]{exec_part}{enrich_part}"


def render_markdown_report(summary: dict[str, Any]) -> str:
    """生成适合终端、文件保存及 GitHub Actions Step Summary 的结构化 Markdown 报告。"""
    mode_label = (
        "Apify Pro Enrichment (`kkhome/sec-edgar-funding-leads`)"
        if summary["mode"] == "apify"
        else "Standalone Free Mode (Official SEC EDGAR Atom + XML)"
    )
    lines = [
        f"# SEC Form D Funding Radar ({summary['leadsCount']} Operating Startups)",
        "",
        f"- **Mode:** {mode_label}",
        f"- **Generated:** {summary['generatedAtUtc']}",
        f"- **Combined Disclosed Offering:** {format_usd(summary['totalOfferingUsd'])} (Sold: {format_usd(summary['totalSoldUsd'])})",
    ]
    if summary["byIndustry"]:
        ind_str = ", ".join(f"{k} ({v})" for k, v in summary["byIndustry"].items())
        lines.append(f"- **Top Industries:** {ind_str}")
    if summary["byState"]:
        st_str = ", ".join(f"{k} ({v})" for k, v in summary["byState"].items())
        lines.append(f"- **Top States:** {st_str}")
    if summary["mode"] == "apify":
        lines.append(f"- **Enrichment Coverage:** {summary['websitesFound']} websites · {summary['emailsFound']} public email matches")
    lines.append("")

    if not summary["leads"]:
        lines.append("_No newly filed SEC Form D leads matched your current filters._")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Company | CIK | Offering | Sold | Exemptions | Industry | Location | Executives | Enrichment / Filing |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for lead in summary["leads"]:
        company = str(lead.get("companyName") or "").replace("|", "\\|")
        cik = str(lead.get("cik") or "")
        offering = format_usd(lead.get("totalOfferingAmount"), indefinite=bool(lead.get("isIndefiniteOffering")))
        sold = format_usd(lead.get("totalAmountSold")) if lead.get("totalAmountSold") is not None else "-"
        ex = ", ".join(str(e) for e in (lead.get("exemptions") or [])[:2]) or "-"
        ind = str(lead.get("industryGroup") or "-").replace("|", "\\|")
        loc = ", ".join(str(p) for p in (lead.get("city"), lead.get("state")) if p) or "-"
        execs = ", ".join(str(n) for n in (lead.get("executiveNames") or [])[:2]).replace("|", "\\|") or "-"
        extras: list[str] = []
        if lead.get("companyWebsite"):
            extras.append(f"[Site]({lead['companyWebsite']})")
        if lead.get("contactEmails"):
            extras.append(", ".join(str(e) for e in lead["contactEmails"][:2]))
        if lead.get("filingUrl"):
            extras.append(f"[Form D]({lead['filingUrl']})")
        extra_col = " · ".join(extras) or "-"
        lines.append(f"| {company} | `{cik}` | {offering} | {sold} | {ex} | {ind} | {loc} | {execs} | {extra_col} |")

    lines.append("")
    if summary["mode"] == "standalone":
        lines.append(
            f"> Need corporate websites, public business emails, tech stack & cross-run deduplication? "
            f"Set `APIFY_TOKEN` to activate [`kkhome/sec-edgar-funding-leads`]({APIFY_ACTOR_STORE_URL}) "
            f"or pair with [`kkhome/yc-startup-founder-leads`]({APIFY_YC_ACTOR_URL})."
        )
    return "\n".join(lines) + "\n"


def format_slack_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造 Slack Block Kit 融资雷达告警载荷。"""
    count = summary["leadsCount"]
    total_str = format_usd(summary["totalOfferingUsd"])
    mode_tag = "Apify Pro Enriched" if summary["mode"] == "apify" else "SEC EDGAR Free"
    ind_str = ", ".join(f"{k} ({v})" for k, v in list(summary["byIndustry"].items())[:4]) or "Mixed"
    st_str = ", ".join(f"{k} ({v})" for k, v in list(summary["byState"].items())[:5]) or "US"

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"SEC Form D Funding Radar: {count} New Startup(s) ({total_str})",
                "emoji": False,
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Mode & Total:*\n{mode_tag} · {total_str}"},
                {"type": "mrkdwn", "text": f"*Top Industries / States:*\n{ind_str} | {st_str}"},
            ],
        },
        {"type": "divider"},
    ]

    for lead in summary["leads"][:MAX_WEBHOOK_ITEMS]:
        link = lead.get("filingUrl") or APIFY_ACTOR_STORE_URL
        line = _format_lead_headline(lead).replace("**", "*")
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"{line} (<{link}|Form D>)"},
            }
        )

    remaining = count - min(count, MAX_WEBHOOK_ITEMS)
    footer_bits = [f"UTC: {summary['generatedAtUtc']}", f"Enrich via <{APIFY_ACTOR_STORE_URL}|kkhome/sec-edgar-funding-leads>"]
    if remaining > 0:
        footer_bits.insert(0, f"+{remaining} more filing(s)")
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": " | ".join(footer_bits)}]})

    return {
        "text": f"SEC Form D Funding Radar: {count} newly funded startup(s), total {total_str}.",
        "blocks": blocks,
    }


def format_discord_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造 Discord Webhook Embed 融资雷达告警载荷。"""
    count = summary["leadsCount"]
    total_str = format_usd(summary["totalOfferingUsd"])
    lines = [f"- {_format_lead_headline(lead)}" for lead in summary["leads"][:MAX_WEBHOOK_ITEMS]]
    remaining = count - min(count, MAX_WEBHOOK_ITEMS)
    if remaining > 0:
        lines.append(f"\n*...and {remaining} additional SEC Form D filing(s).*")

    return {
        "content": f"SEC Form D Funding Radar detected **{count}** newly funded startup(s) totaling **{total_str}**.",
        "embeds": [
            {
                "title": f"SEC Form D Funding Radar ({count} Startups · {total_str})",
                "url": APIFY_ACTOR_STORE_URL,
                "color": 0x1D4ED8 if summary["mode"] == "apify" else 0x059669,
                "description": "\n".join(lines)[:3800],
                "fields": [
                    {
                        "name": "Mode",
                        "value": "Apify Pro Enriched" if summary["mode"] == "apify" else "SEC EDGAR Standalone",
                        "inline": True,
                    },
                    {
                        "name": "Top States",
                        "value": ", ".join(f"{k}: {v}" for k, v in summary["byState"].items()) or "US",
                        "inline": True,
                    },
                ],
                "footer": {"text": f"sec-form-d-funding-radar · {summary['generatedAtUtc']}"},
            }
        ],
    }


def format_feishu_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造飞书 / Lark 交互式卡片融资告警载荷。"""
    count = summary["leadsCount"]
    total_str = format_usd(summary["totalOfferingUsd"])
    mode_label = "Apify Pro 云端富化" if summary["mode"] == "apify" else "SEC EDGAR 官方免费直连"
    lead_lines = [
        f"{idx}. {_format_lead_headline(lead)}"
        for idx, lead in enumerate(summary["leads"][:MAX_WEBHOOK_ITEMS], start=1)
    ]
    remaining = count - min(count, MAX_WEBHOOK_ITEMS)
    if remaining > 0:
        lead_lines.append(f"\n*另有 {remaining} 家新融资企业未展开，请查看完整报告。*")

    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": "blue",
                "title": {
                    "tag": "plain_text",
                    "content": f"SEC Form D 新融资雷达：{count} 家初创企业（合计 {total_str}）",
                },
            },
            "elements": [
                {
                    "tag": "div",
                    "text": {
                        "tag": "lark_md",
                        "content": f"**运行模式：** {mode_label}\n**时间：** {summary['generatedAtUtc']}",
                    },
                },
                {"tag": "hr"},
                {"tag": "div", "text": {"tag": "lark_md", "content": "\n".join(lead_lines)}},
                {
                    "tag": "note",
                    "elements": [
                        {
                            "tag": "plain_text",
                            "content": f"Powered by sec-form-d-funding-radar · {APIFY_ACTOR_STORE_URL}",
                        }
                    ],
                },
            ],
        },
    }


def format_dingtalk_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造钉钉机器人 Markdown 告警载荷（严格使用钉钉规范字段 `msgtype`）。"""
    count = summary["leadsCount"]
    total_str = format_usd(summary["totalOfferingUsd"])
    mode_label = "Apify Pro 云端富化" if summary["mode"] == "apify" else "SEC EDGAR 官方免费直连"
    lines = [
        f"### SEC Form D 新融资初创公司雷达（{count} 家 · {total_str}）",
        f"- **运行模式：** {mode_label}",
        f"- **统计时间：** {summary['generatedAtUtc']}",
        "",
        "---",
    ]
    for lead in summary["leads"][:MAX_WEBHOOK_ITEMS]:
        lines.append(f"- {_format_lead_headline(lead)}")
    remaining = count - min(count, MAX_WEBHOOK_ITEMS)
    if remaining > 0:
        lines.append(f"\n> 另有 {remaining} 家匹配申报未展开。")
    lines.append(f"\n> 邮箱/技术栈深度富化：[kkhome/sec-edgar-funding-leads]({APIFY_ACTOR_STORE_URL})")

    return {
        "msgtype": "markdown",
        "markdown": {
            "title": f"SEC Form D 融资雷达：{count} 家初创公司（{total_str}）",
            "text": "\n".join(lines),
        },
    }


def format_teams_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造 Microsoft Teams Adaptive Card Webhook 告警载荷（兼容 Teams Workflows / Incoming Webhook）。"""
    count = summary["leadsCount"]
    total_str = format_usd(summary["totalOfferingUsd"])
    mode_label = "Apify Pro Enriched" if summary["mode"] == "apify" else "Official SEC EDGAR (Free)"
    facts = [
        {"title": "Mode", "value": mode_label},
        {"title": "Matched Startups", "value": str(count)},
        {"title": "Combined Offering", "value": total_str},
        {"title": "Generated (UTC)", "value": summary["generatedAtUtc"]},
    ]
    body_blocks: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "text": f"SEC Form D Funding Radar — {count} Newly Funded Startup(s)",
        },
        {"type": "FactSet", "facts": facts},
    ]
    for lead in summary["leads"][:MAX_WEBHOOK_ITEMS]:
        body_blocks.append(
            {
                "type": "TextBlock",
                "wrap": True,
                "text": f"• {_format_lead_headline(lead)}",
            }
        )

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body_blocks,
                    "actions": [
                        {
                            "type": "Action.OpenUrl",
                            "title": "Enrich Emails & Tech via Apify",
                            "url": APIFY_ACTOR_STORE_URL,
                        }
                    ],
                },
            }
        ],
    }


def format_generic_payload(summary: dict[str, Any]) -> dict[str, Any]:
    """构造通用 JSON Webhook 载荷，便于接入自定义后端、n8n、Make 或 Clay。"""
    return {
        "event": "sec_form_d_funding_radar",
        "mode": summary["mode"],
        "generatedAtUtc": summary["generatedAtUtc"],
        "leadsCount": summary["leadsCount"],
        "totalOfferingUsd": summary["totalOfferingUsd"],
        "totalSoldUsd": summary["totalSoldUsd"],
        "byState": summary["byState"],
        "byIndustry": summary["byIndustry"],
        "byExemption": summary["byExemption"],
        "leads": summary["leads"],
    }


def format_webhook_payload(platform: str, summary: dict[str, Any]) -> dict[str, Any]:
    """按目标平台分发对应的原生 Webhook 消息格式化器。"""
    if platform == "slack":
        return format_slack_payload(summary)
    if platform == "discord":
        return format_discord_payload(summary)
    if platform == "feishu":
        return format_feishu_payload(summary)
    if platform == "dingtalk":
        return format_dingtalk_payload(summary)
    if platform == "teams":
        return format_teams_payload(summary)
    return format_generic_payload(summary)


def send_webhook_alert(
    webhook_url: str,
    payload: dict[str, Any],
    *,
    timeout: float = 20.0,
    max_retries: int = 3,
    resolve_dns: bool = True,
    _allow_test_http: bool = False,
) -> int:
    """经过严格 SSRF 护栏校验与防重定向保护后，向 Webhook 通道投递 JSON 告警并返回 HTTP 状态码。"""
    target_url = webhook_url.strip()
    if _allow_test_http and target_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        validated_url = target_url
    else:
        validated_url = validate_webhook_url(target_url, resolve_dns=resolve_dns)

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    status, resp_bytes = http_request_with_retry(
        validated_url,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "sec-form-d-funding-radar/1.0",
        },
        body=body,
        timeout=timeout,
        max_retries=max_retries,
        allow_redirects=False,
    )
    if status < 200 or status >= 300:
        err_msg = resp_bytes.decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"Webhook 推送失败（HTTP {status}）: {err_msg}")
    return status


def _load_seen_state(state_file: str | None) -> set[str]:
    """读取本地去重状态文件（用于 Standalone 模式跨次运行去重）。"""
    if not state_file:
        return set()
    path = Path(state_file)
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data if x}
        if isinstance(data, dict) and isinstance(data.get("seenAccessions"), list):
            return {str(x) for x in data["seenAccessions"] if x}
    except (OSError, json.JSONDecodeError):
        return set()
    return set()


def _save_seen_state(state_file: str | None, seen: set[str], max_keep: int = 2000) -> None:
    """持久化本地去重状态文件，保留最近 max_keep 条 Accession Number。"""
    if not state_file:
        return
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(seen)[-max_keep:]
    payload = {
        "updatedAtUtc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seenAccessions": ordered,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _write_github_integrations(summary: dict[str, Any], markdown_text: str, notified: bool) -> None:
    """若处于 GitHub Actions 运行环境中，自动写入 GITHUB_STEP_SUMMARY 与 GITHUB_OUTPUT。"""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(markdown_text)
        except OSError:
            pass

    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        try:
            with open(output_path, "a", encoding="utf-8") as fh:
                fh.write(f"leads_count={summary['leadsCount']}\n")
                fh.write(f"mode={summary['mode']}\n")
                fh.write(f"total_offering_usd={summary['totalOfferingUsd']}\n")
                fh.write(f"notified={'true' if notified else 'false'}\n")
        except OSError:
            pass


def run_sec_radar(
    *,
    mode: str = "auto",
    sec_user_agent: str = DEFAULT_SEC_USER_AGENT,
    apify_token: str = "",
    min_offering_amount: int = 0,
    max_offering_amount: int = 0,
    exclude_pooled_funds: bool = True,
    include_amendments: bool = False,
    states: list[str] | None = None,
    industry_groups: list[str] | None = None,
    exemptions: list[str] | None = None,
    search_query: str = "",
    days_back: int = 14,
    limit: int = 20,
    atom_count: int = 40,
    enrich_company_website: bool = True,
    skip_previous_filings: bool = True,
    dedup_list_name: str = "daily-sec-funding-radar",
    webhook_url: str = "",
    webhook_platform: str = "auto",
    output_format: str = "markdown",
    output_file: str = "",
    state_file: str = "",
    max_rps: float = DEFAULT_MAX_RPS,
    timeout: float = 20.0,
    dry_run: bool = False,
    api_base: str = DEFAULT_APIFY_API_BASE,
    atom_url_override: str | None = None,
    resolve_webhook_dns: bool = True,
    _allow_test_http: bool = False,
) -> dict[str, Any]:
    """执行完整 SEC Form D 融资监控管线（采集 -> 过滤 -> 聚合 -> 导出 -> Webhook 告警）。"""
    effective_mode = resolve_execution_mode(mode, apify_token)

    # 非 dry-run 且配置了 Webhook 时，先做 SSRF 静态校验以快速暴露错误配置
    clean_webhook = (webhook_url or "").strip()
    if clean_webhook and not dry_run:
        if not (_allow_test_http and clean_webhook.startswith(("http://127.0.0.1:", "http://localhost:"))):
            validate_webhook_url(clean_webhook, resolve_dns=resolve_webhook_dns)

    seen_accessions = _load_seen_state(state_file) if effective_mode == "standalone" else set()

    if effective_mode == "apify":
        actor_payload = build_apify_actor_payload(
            search_query=search_query,
            days_back=days_back,
            include_amendments=include_amendments,
            min_offering_amount=min_offering_amount,
            max_offering_amount=max_offering_amount,
            industry_groups=industry_groups,
            exclude_pooled_funds=exclude_pooled_funds,
            states=states,
            exemptions=exemptions,
            enrich_company_website=enrich_company_website,
            skip_previous_filings=skip_previous_filings,
            dedup_list_name=dedup_list_name,
            max_results=limit,
        )
        leads, fetch_stats = fetch_apify_enriched_leads(
            apify_token=apify_token,
            actor_payload=actor_payload,
            api_base=api_base,
            timeout=max(60.0, timeout),
        )
    else:
        leads, fetch_stats = fetch_standalone_sec_leads(
            user_agent=sec_user_agent,
            atom_count=atom_count,
            limit=limit,
            exclude_pooled_funds=exclude_pooled_funds,
            include_amendments=include_amendments,
            min_offering_amount=min_offering_amount,
            max_offering_amount=max_offering_amount,
            states=states,
            industry_groups=industry_groups,
            exemptions=exemptions,
            search_query=search_query,
            seen_accessions=seen_accessions,
            max_rps=max_rps,
            timeout=timeout,
            atom_url_override=atom_url_override,
        )

    summary = summarize_leads(leads, mode=effective_mode, stats=fetch_stats)
    markdown_report = render_markdown_report(summary)
    platform = detect_webhook_platform(clean_webhook, webhook_platform) if clean_webhook else detect_webhook_platform("", webhook_platform)
    webhook_payload = format_webhook_payload(platform, summary) if summary["leadsCount"] > 0 else None

    if output_file:
        out_path = Path(output_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if output_format.strip().lower() == "json":
            out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(markdown_report, encoding="utf-8")

    notified = False
    webhook_status: int | None = None
    status_label = "completed"

    if summary["leadsCount"] == 0:
        status_label = "silent"
    elif dry_run:
        status_label = "dry_run"
    elif clean_webhook and webhook_payload is not None:
        webhook_status = send_webhook_alert(
            clean_webhook,
            webhook_payload,
            timeout=timeout,
            resolve_dns=resolve_webhook_dns,
            _allow_test_http=_allow_test_http,
        )
        notified = True
        status_label = "notified"

    # 仅在非干跑且 Standalone 模式下更新本地去重状态
    if not dry_run and effective_mode == "standalone" and state_file and leads:
        for item in leads:
            acc = str(item.get("accessionNumber") or "").strip()
            if acc:
                seen_accessions.add(acc)
        _save_seen_state(state_file, seen_accessions)

    _write_github_integrations(summary, markdown_report, notified)

    return {
        "status": status_label,
        "mode": effective_mode,
        "platform": platform,
        "notified": notified,
        "webhookStatus": webhook_status,
        "leadsCount": summary["leadsCount"],
        "summary": summary,
        "markdown": markdown_report,
        "webhookPayload": webhook_payload,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    """构建零依赖 CLI 参数解析器，所有选项均支持环境变量默认值回退。"""
    env = os.environ
    parser = argparse.ArgumentParser(
        prog="sec-form-d-funding-radar",
        description=(
            "零依赖 SEC EDGAR Form D 融资监控雷达：默认免费直连官方 SEC Atom + XML，"
            "配置 APIFY_TOKEN 后自动激活 kkhome/sec-edgar-funding-leads 云端邮箱/技术栈富化。"
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "standalone", "apify"),
        default=env.get("RADAR_MODE", "auto"),
        help="运行模式：auto（有 APIFY_TOKEN 时启用 Apify 富化，否则免费直连 SEC）| standalone | apify",
    )
    parser.add_argument(
        "--user-agent",
        default=env.get("SEC_USER_AGENT", DEFAULT_SEC_USER_AGENT),
        help="符合 SEC Fair Access 规范的自定义 User-Agent（如 'MyApp/1.0 (ops@example.com)'）",
    )
    parser.add_argument(
        "--apify-token",
        default=env.get("APIFY_TOKEN", ""),
        help="可选 Apify Token；提供后自动切换至 kkhome/sec-edgar-funding-leads 云端富化",
    )
    parser.add_argument(
        "--min-amount",
        type=int,
        default=_parse_int(env.get("MIN_OFFERING_AMOUNT"), 0, minimum=0),
        help="最低融资金额过滤（美元，例如 1000000 表示 >= $1,000,000；默认 0 不限）",
    )
    parser.add_argument(
        "--max-amount",
        type=int,
        default=_parse_int(env.get("MAX_OFFERING_AMOUNT"), 0, minimum=0),
        help="最高融资金额上限（美元，默认 0 不限）",
    )
    parser.add_argument(
        "--exclude-pooled-funds",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(env.get("EXCLUDE_POOLED_FUNDS"), True),
        help="是否过滤纯基金/LP/SPV，只保留真实运营初创公司（默认开启）",
    )
    parser.add_argument(
        "--include-amendments",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(env.get("INCLUDE_AMENDMENTS"), False),
        help="是否包含 Form D/A 修正申报（默认仅抓取首次 Form D）",
    )
    parser.add_argument("--states", default=env.get("STATES", ""), help="逗号分隔的美国 2 位州代码（如 CA,NY,TX）")
    parser.add_argument(
        "--industries",
        default=env.get("INDUSTRY_GROUPS", ""),
        help="逗号分隔的 SEC 行业组关键词（如 Technology,Biotechnology）",
    )
    parser.add_argument(
        "--exemptions",
        default=env.get("EXEMPTIONS", ""),
        help="逗号分隔的豁免条款过滤（如 506(b),506(c)）",
    )
    parser.add_argument("--query", default=env.get("SEARCH_QUERY", ""), help="可选公司/行业搜索关键词")
    parser.add_argument(
        "--days-back",
        type=int,
        default=_parse_int(env.get("DAYS_BACK"), 14, minimum=0, maximum=365),
        help="Apify 模式下向前回溯天数（默认 14 天）",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=_parse_int(env.get("LIMIT"), 20, minimum=1, maximum=1000),
        help="最多输出多少条匹配的 Form D 融资线索（默认 20）",
    )
    parser.add_argument(
        "--atom-count",
        type=int,
        default=_parse_int(env.get("ATOM_COUNT"), 40, minimum=10, maximum=100),
        help="Standalone 模式下从 SEC Atom Feed 拉取的申报条数（自动对齐至 10/20/40/80/100）",
    )
    parser.add_argument(
        "--enrich-website",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(env.get("ENRICH_COMPANY_WEBSITE"), True),
        help="Apify 模式下是否开启官网/公开业务邮箱/技术栈富化（默认开启）",
    )
    parser.add_argument(
        "--skip-previous",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(env.get("SKIP_PREVIOUS_FILINGS"), True),
        help="Apify 模式下是否开启跨运行 KVS 去重（默认开启）",
    )
    parser.add_argument(
        "--dedup-list",
        default=env.get("DEDUP_LIST_NAME", "daily-sec-funding-radar"),
        help="Apify 跨运行去重分桶名称",
    )
    parser.add_argument("--webhook-url", default=env.get("WEBHOOK_URL", ""), help="可选 HTTPS Webhook 告警地址")
    parser.add_argument(
        "--webhook-platform",
        default=env.get("WEBHOOK_PLATFORM", "auto"),
        help="Webhook 通道类型：auto | slack | discord | feishu | dingtalk | teams | generic",
    )
    parser.add_argument(
        "--output-format",
        choices=("markdown", "json", "both"),
        default=env.get("OUTPUT_FORMAT", "markdown").strip().lower() or "markdown",
        help="标准输出格式：markdown | json | both",
    )
    parser.add_argument("--output-file", default=env.get("OUTPUT_FILE", ""), help="可选报告保存路径")
    parser.add_argument("--state-file", default=env.get("STATE_FILE", ""), help="可选 Standalone 本地去重状态文件")
    parser.add_argument("--rate-limit", type=float, default=DEFAULT_MAX_RPS, help="SEC 请求限速上限 req/s（最高 8.0）")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP 单次请求超时秒数（默认 20）")
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(env.get("DRY_RUN"), False),
        help="干跑模式：抓取并渲染报告与 Webhook 预览，但不实际发送 Webhook",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """命令行与 GitHub Actions 统一主入口。"""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        result = run_sec_radar(
            mode=args.mode,
            sec_user_agent=args.user_agent,
            apify_token=args.apify_token,
            min_offering_amount=args.min_amount,
            max_offering_amount=args.max_amount,
            exclude_pooled_funds=args.exclude_pooled_funds,
            include_amendments=args.include_amendments,
            states=_parse_csv_list(args.states),
            industry_groups=_parse_csv_list(args.industries),
            exemptions=_parse_csv_list(args.exemptions),
            search_query=args.query,
            days_back=args.days_back,
            limit=args.limit,
            atom_count=args.atom_count,
            enrich_company_website=args.enrich_website,
            skip_previous_filings=args.skip_previous,
            dedup_list_name=args.dedup_list,
            webhook_url=args.webhook_url,
            webhook_platform=args.webhook_platform,
            output_format=args.output_format,
            output_file=args.output_file,
            state_file=args.state_file,
            max_rps=args.rate_limit,
            timeout=args.timeout,
            dry_run=args.dry_run,
            api_base=os.environ.get("APIFY_API_BASE", DEFAULT_APIFY_API_BASE),
        )
    except Exception as exc:
        print(f"[ERROR] SEC Form D 融资雷达执行失败: {exc}", file=sys.stderr)
        return 1

    fmt = args.output_format.strip().lower()
    if fmt in ("markdown", "both"):
        print(result["markdown"], end="")
    if fmt in ("json", "both"):
        print(json.dumps(result["summary"], ensure_ascii=False, indent=2))

    if result["status"] == "silent":
        print(f"[OK] 本次运行（mode={result['mode']}）未命中新融资线索，已静默跳过推送。", file=sys.stderr)
    elif result["status"] == "dry_run":
        print(
            f"[DRY_RUN] mode={result['mode']} 命中 {result['leadsCount']} 条 Form D 融资线索"
            f"（合计 {format_usd(result['summary']['totalOfferingUsd'])}），已跳过实际 Webhook 投递。",
            file=sys.stderr,
        )
    elif result["status"] == "notified":
        print(
            f"[OK] 已向 {result['platform']} 推送 {result['leadsCount']} 条新融资线索（HTTP {result['webhookStatus']}）。",
            file=sys.stderr,
        )
    else:
        print(
            f"[OK] mode={result['mode']} 完成，输出 {result['leadsCount']} 条 Form D 融资线索。",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
