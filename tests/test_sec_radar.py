#!/usr/bin/env python3
"""SEC Form D Funding Radar 零依赖全量单元测试（仅使用 Python 标准库 unittest）。

覆盖范围：
1. SEC EDGAR Atom Feed（含 ISO-8859-1 编码声明、D 与 D/A、Item 3C 提示）真实结构解析与 count 对齐；
2. SEC Form D primary_doc.xml（实体初创公司、纯投资基金/LP、Indefinite 额度、带命名空间 XML）解析；
3. 基金过滤（不误杀名称含 Fund 的实体科技公司）、最低/最高融资金额阈值、豁免条款与行业/州过滤；
4. 严格 SSRF 护栏（协议/账密/私网/回环/云元数据/CGNAT/IPv4-mapped IPv6/DNS 解析内网 IP/禁止 302 重定向）；
5. 5 大 Webhook 通道（Slack / Discord / Feishu / DingTalk `msgtype` / Microsoft Teams）与 generic 载荷校验；
6. Apify Pro 富化模式自动激活、Payload Schema 对齐与本地 HTTP Mock 端到端测试；
7. Standalone 模式本地 HTTP Mock 端到端测试（含 primary_doc.xml 404 回退 index.json、本地去重、dry-run 与 CLI）。
"""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

# 将 scripts 目录加入模块搜索路径
SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_sec_radar as radar  # 导入位于 scripts 目录下的核心雷达模块

# 真实 SEC EDGAR Atom Feed 样本（保留 ISO-8859-1 声明与 HTML 转义 summary 结构）
SAMPLE_ATOM_FEED_BYTES = b"""<?xml version="1.0" encoding="ISO-8859-1" ?>
<feed xmlns="http://www.w3.org/2005/Atom">
<title>Latest Filings - Fri, 01 Jan 2027 05:44:34 EST</title>
<updated>2027-01-01T05:44:34-05:00</updated>
<entry>
  <title>D - Eagle AI Corp. (0002172715) (Filer)</title>
  <link rel="alternate" type="text/html" href="https://www.sec.gov/Archives/edgar/data/2172715/000095015726001397/0000950157-26-001397-index.htm"/>
  <summary type="html">
   &lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0000950157-26-001397 &lt;b&gt;Size:&lt;/b&gt; 6 KB
  </summary>
  <updated>2026-12-31T17:17:15-05:00</updated>
  <category scheme="https://www.sec.gov/" label="form type" term="D"/>
  <id>urn:tag:sec.gov,2008:accession-number=0000950157-26-001397</id>
</entry>
<entry>
  <title>D - WndrCo Holdings HRX LP (0002158573) (Filer)</title>
  <link rel="alternate" type="text/html" href="https://www.sec.gov/Archives/edgar/data/2158573/000215857326000001/0002158573-26-000001-index.htm"/>
  <summary type="html">
   &lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0002158573-26-000001 &lt;b&gt;Size:&lt;/b&gt; 7 KB
   &lt;br&gt;Item 3C: Investment Company Act Section 3(c)
   &lt;br&gt;Item 3C.7: Section 3(c)(7)
  </summary>
  <updated>2026-12-31T17:28:02-05:00</updated>
  <category scheme="https://www.sec.gov/" label="form type" term="D"/>
  <id>urn:tag:sec.gov,2008:accession-number=0002158573-26-000001</id>
</entry>
<entry>
  <title>D/A - Legacy Amendment Corp (0001999999) (Filer)</title>
  <link rel="alternate" type="text/html" href="https://www.sec.gov/Archives/edgar/data/1999999/000199999926000002/0001999999-26-000002-index.htm"/>
  <summary type="html">
   &lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0001999999-26-000002 &lt;b&gt;Size:&lt;/b&gt; 5 KB
  </summary>
  <updated>2026-12-31T16:10:00-05:00</updated>
  <category scheme="https://www.sec.gov/" label="form type" term="D/A"/>
  <id>urn:tag:sec.gov,2008:accession-number=0001999999-26-000002</id>
</entry>
</feed>
"""

# 真实 Form D primary_doc.xml 样本 1：运营型 AI 创业公司（$12.5M，Rule 506(b)）
SAMPLE_STARTUP_FORM_D_XML = """<?xml version="1.0"?>
<edgarSubmission>
    <schemaVersion>X0708</schemaVersion>
    <submissionType>D</submissionType>
    <primaryIssuer>
        <cik>0002172715</cik>
        <entityName>Eagle AI Corp.</entityName>
        <issuerAddress>
            <street1>120 FIFTH AVENUE, 4TH FLOOR</street1>
            <city>NEW YORK</city>
            <stateOrCountry>NY</stateOrCountry>
            <stateOrCountryDescription>NEW YORK</stateOrCountryDescription>
            <zipCode>10011</zipCode>
        </issuerAddress>
        <issuerPhoneNumber>646-419-9524</issuerPhoneNumber>
        <jurisdictionOfInc>DELAWARE</jurisdictionOfInc>
        <entityType>Corporation</entityType>
        <yearOfInc>
            <withinFiveYears>true</withinFiveYears>
            <value>2025</value>
        </yearOfInc>
    </primaryIssuer>
    <relatedPersonsList>
        <relatedPersonInfo>
            <relatedPersonName>
                <firstName>Patrick</firstName>
                <middleName>N/A</middleName>
                <lastName>Colangelo</lastName>
            </relatedPersonName>
            <relatedPersonAddress>
                <city>New York</city>
                <stateOrCountry>NY</stateOrCountry>
            </relatedPersonAddress>
            <relatedPersonRelationshipList>
                <relationship>Executive Officer</relationship>
                <relationship>Director</relationship>
            </relatedPersonRelationshipList>
            <relationshipClarification>Chief Executive Officer</relationshipClarification>
        </relatedPersonInfo>
        <relatedPersonInfo>
            <relatedPersonName>
                <firstName>Elena</firstName>
                <lastName>Vance</lastName>
            </relatedPersonName>
            <relatedPersonRelationshipList>
                <relationship>Executive Officer</relationship>
            </relatedPersonRelationshipList>
        </relatedPersonInfo>
    </relatedPersonsList>
    <offeringData>
        <industryGroup>
            <industryGroupType>Other Technology</industryGroupType>
        </industryGroup>
        <issuerSize>
            <revenueRange>$1 - $1,000,000</revenueRange>
        </issuerSize>
        <federalExemptionsExclusions>
            <item>06b</item>
        </federalExemptionsExclusions>
        <typeOfFiling>
            <newOrAmendment><isAmendment>false</isAmendment></newOrAmendment>
            <dateOfFirstSale><value>2026-12-20</value></dateOfFirstSale>
        </typeOfFiling>
        <typesOfSecuritiesOffered>
            <isEquityType>true</isEquityType>
        </typesOfSecuritiesOffered>
        <minimumInvestmentAccepted>50000</minimumInvestmentAccepted>
        <offeringSalesAmounts>
            <totalOfferingAmount>12500000</totalOfferingAmount>
            <totalAmountSold>9200000</totalAmountSold>
            <totalRemaining>3300000</totalRemaining>
        </offeringSalesAmounts>
        <investors>
            <hasNonAccreditedInvestors>false</hasNonAccreditedInvestors>
            <totalNumberAlreadyInvested>14</totalNumberAlreadyInvested>
        </investors>
        <signatureBlock>
            <signature>
                <nameOfSigner>Patrick Colangelo</nameOfSigner>
                <signatureTitle>CEO</signatureTitle>
                <signatureDate>2026-12-31</signatureDate>
            </signature>
        </signatureBlock>
    </offeringData>
</edgarSubmission>
"""

# 真实 Form D 样本 2：私募/对冲基金载体（Pooled Investment Fund + 3C.7）
SAMPLE_FUND_FORM_D_XML = """<?xml version="1.0"?>
<edgarSubmission>
    <schemaVersion>X0708</schemaVersion>
    <submissionType>D</submissionType>
    <primaryIssuer>
        <cik>0002158573</cik>
        <entityName>WndrCo Holdings HRX LP</entityName>
        <issuerAddress>
            <city>Los Angeles</city>
            <stateOrCountry>CA</stateOrCountry>
            <stateOrCountryDescription>CALIFORNIA</stateOrCountryDescription>
        </issuerAddress>
        <entityType>Limited Partnership</entityType>
    </primaryIssuer>
    <offeringData>
        <industryGroup>
            <industryGroupType>Pooled Investment Fund</industryGroupType>
            <investmentFundInfo>
                <investmentFundType>Venture Capital Fund</investmentFundType>
            </investmentFundInfo>
        </industryGroup>
        <federalExemptionsExclusions>
            <item>06b</item>
            <item>3C.7</item>
        </federalExemptionsExclusions>
        <typeOfFiling>
            <newOrAmendment><isAmendment>false</isAmendment></newOrAmendment>
        </typeOfFiling>
        <typesOfSecuritiesOffered>
            <isPooledInvestmentFundType>true</isPooledInvestmentFundType>
        </typesOfSecuritiesOffered>
        <offeringSalesAmounts>
            <totalOfferingAmount>Indefinite</totalOfferingAmount>
            <totalAmountSold>45000000</totalAmountSold>
            <totalRemaining>Indefinite</totalRemaining>
        </offeringSalesAmounts>
    </offeringData>
</edgarSubmission>
"""

# 样本 3：Indefinite 额度但已售 $2,400,000 的实体生物科技公司（Rule 506(c)，带命名空间）
SAMPLE_INDEFINITE_BIOTECH_XML = """<?xml version="1.0"?>
<edgarSubmission xmlns="http://www.sec.gov/edgar/formd">
    <submissionType>D</submissionType>
    <primaryIssuer>
        <cik>2190011</cik>
        <entityName>Fundbox BioLabs, Inc.</entityName>
        <issuerAddress>
            <city>Boston</city>
            <stateOrCountry>MA</stateOrCountry>
            <stateOrCountryDescription>MASSACHUSETTS</stateOrCountryDescription>
        </issuerAddress>
        <entityType>Corporation</entityType>
    </primaryIssuer>
    <offeringData>
        <industryGroup>
            <industryGroupType>Biotechnology</industryGroupType>
        </industryGroup>
        <federalExemptionsExclusions>
            <item>06c</item>
        </federalExemptionsExclusions>
        <typeOfFiling>
            <newOrAmendment><isAmendment>false</isAmendment></newOrAmendment>
        </typeOfFiling>
        <typesOfSecuritiesOffered>
            <isEquityType>true</isEquityType>
        </typesOfSecuritiesOffered>
        <offeringSalesAmounts>
            <totalOfferingAmount>Indefinite</totalOfferingAmount>
            <totalAmountSold>2400000</totalAmountSold>
            <totalRemaining>Indefinite</totalRemaining>
        </offeringSalesAmounts>
    </offeringData>
</edgarSubmission>
"""

# 样本 4：小额天使轮实体公司（$250,000，用于验证最低金额阈值拦截）
SAMPLE_SMALL_SEED_XML = """<?xml version="1.0"?>
<edgarSubmission>
    <submissionType>D</submissionType>
    <primaryIssuer>
        <cik>2190099</cik>
        <entityName>Tiny Garage SaaS LLC</entityName>
        <issuerAddress>
            <city>Austin</city>
            <stateOrCountry>TX</stateOrCountry>
        </issuerAddress>
        <entityType>Limited Liability Company</entityType>
    </primaryIssuer>
    <offeringData>
        <industryGroup>
            <industryGroupType>Other Technology</industryGroupType>
        </industryGroup>
        <federalExemptionsExclusions>
            <item>06b</item>
        </federalExemptionsExclusions>
        <typeOfFiling>
            <newOrAmendment><isAmendment>false</isAmendment></newOrAmendment>
        </typeOfFiling>
        <offeringSalesAmounts>
            <totalOfferingAmount>250000</totalOfferingAmount>
            <totalAmountSold>150000</totalAmountSold>
            <totalRemaining>100000</totalRemaining>
        </offeringSalesAmounts>
    </offeringData>
</edgarSubmission>
"""


class TestSecAtomAndXmlParsing(unittest.TestCase):
    """验证 SEC EDGAR Atom Feed 与 Form D XML 解析准确性。"""

    def test_normalize_atom_count_aligns_to_sec_discrete_values(self) -> None:
        self.assertEqual(radar.normalize_atom_count(3), 10)
        self.assertEqual(radar.normalize_atom_count(10), 10)
        self.assertEqual(radar.normalize_atom_count(15), 20)
        self.assertEqual(radar.normalize_atom_count(40), 40)
        self.assertEqual(radar.normalize_atom_count(55), 80)
        self.assertEqual(radar.normalize_atom_count(180), 100)

    def test_parse_sec_atom_feed_real_structure(self) -> None:
        entries = radar.parse_sec_atom_feed(SAMPLE_ATOM_FEED_BYTES)
        self.assertEqual(len(entries), 3)

        first = entries[0]
        self.assertEqual(first["formType"], "D")
        self.assertFalse(first["isAmendment"])
        self.assertEqual(first["companyName"], "Eagle AI Corp.")
        self.assertEqual(first["cik"], "0002172715")
        self.assertEqual(first["accessionNumber"], "0000950157-26-001397")
        self.assertEqual(first["filingDate"], "2026-12-31")
        self.assertFalse(first["hasSection3cHint"])
        self.assertEqual(
            first["xmlUrl"],
            "https://www.sec.gov/Archives/edgar/data/2172715/000095015726001397/primary_doc.xml",
        )

        # 验证 Item 3C 基金前置识别与 D/A 修正申报识别
        self.assertTrue(entries[1]["hasSection3cHint"])
        self.assertTrue(entries[2]["isAmendment"])
        self.assertEqual(entries[2]["formType"], "D/A")

    def test_parse_form_d_xml_operating_startup(self) -> None:
        rec = radar.parse_form_d_xml(
            SAMPLE_STARTUP_FORM_D_XML,
            accession_number="0000950157-26-001397",
            filing_date="2026-12-31",
            xml_url="https://www.sec.gov/Archives/edgar/data/2172715/000095015726001397/primary_doc.xml",
        )
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec["companyName"], "Eagle AI Corp.")
        self.assertEqual(rec["cik"], "0002172715")
        self.assertEqual(rec["totalOfferingAmount"], 12500000)
        self.assertEqual(rec["totalAmountSold"], 9200000)
        self.assertEqual(rec["totalRemaining"], 3300000)
        self.assertFalse(rec["isIndefiniteOffering"])
        self.assertEqual(rec["exemptions"], ["Rule 506(b)"])
        self.assertEqual(rec["industryGroup"], "Other Technology")
        self.assertEqual(rec["state"], "NY")
        self.assertFalse(rec["isPooledInvestmentFund"])
        # 验证 N/A 占位中间名已清洗
        self.assertEqual(rec["executiveNames"], ["Patrick Colangelo", "Elena Vance"])
        self.assertEqual(rec["signerTitle"], "CEO")

    def test_parse_form_d_xml_pooled_fund_and_namespaced_indefinite(self) -> None:
        fund = radar.parse_form_d_xml(SAMPLE_FUND_FORM_D_XML, accession_number="0002158573-26-000001")
        assert fund is not None
        self.assertTrue(fund["isPooledInvestmentFund"])
        self.assertIn("Section 3(c)(7)", fund["exemptions"])
        self.assertTrue(fund["isIndefiniteOffering"])
        self.assertIsNone(fund["totalOfferingAmount"])
        self.assertEqual(fund["totalAmountSold"], 45000000)

        # 验证含命名空间 XML 且公司名含 "Fund" 的实体生物科技公司不被误判为基金
        bio = radar.parse_form_d_xml(SAMPLE_INDEFINITE_BIOTECH_XML, accession_number="0002190011-26-000001")
        assert bio is not None
        self.assertFalse(bio["isPooledInvestmentFund"])
        self.assertEqual(bio["cik"], "0002190011")
        self.assertEqual(bio["exemptions"], ["Rule 506(c)"])
        self.assertTrue(bio["isIndefiniteOffering"])
        self.assertEqual(bio["totalAmountSold"], 2400000)

    def test_user_agent_compliance_validation(self) -> None:
        # 合法应用名 + 联系邮箱正常通过且无 noreply 告警
        err_ok = io.StringIO()
        with contextlib.redirect_stderr(err_ok):
            self.assertEqual(
                radar.validate_sec_user_agent("AcmeRadar/1.0 (ops@acme.com)"),
                "AcmeRadar/1.0 (ops@acme.com)",
            )
        self.assertEqual(err_ok.getvalue(), "")

        # 共享 noreply 默认地址放行但必须向 stderr 输出 [WARN] 提醒配置真实邮箱
        err_warn = io.StringIO()
        with contextlib.redirect_stderr(err_warn):
            self.assertEqual(
                radar.validate_sec_user_agent(radar.DEFAULT_SEC_USER_AGENT),
                radar.DEFAULT_SEC_USER_AGENT,
            )
        self.assertIn("[WARN]", err_warn.getvalue())
        self.assertIn("users.noreply.github.com", err_warn.getvalue())

        # 无邮箱、仅邮箱无主体前缀或通用爬虫 UA 一律拒绝
        for bad in (
            "",
            "   ",
            "Mozilla/5.0 (Macintosh)",
            "curl/8.4.0",
            "python-urllib/3.12",
            "NoSpaceOrEmail",
            "Noctua Radar",
            "ops@acme.com",
            "(contact: ops@acme.com)",
        ):
            with self.subTest(ua=bad):
                with self.assertRaises(ValueError):
                    radar.validate_sec_user_agent(bad)


class TestFiltersAndThresholds(unittest.TestCase):
    """验证基金过滤、融资金额区间、州、行业与豁免条款组合过滤逻辑。"""

    def setUp(self) -> None:
        self.startup = radar.parse_form_d_xml(SAMPLE_STARTUP_FORM_D_XML, accession_number="acc-1")
        self.fund = radar.parse_form_d_xml(SAMPLE_FUND_FORM_D_XML, accession_number="acc-2")
        self.biotech = radar.parse_form_d_xml(SAMPLE_INDEFINITE_BIOTECH_XML, accession_number="acc-3")
        self.small = radar.parse_form_d_xml(SAMPLE_SMALL_SEED_XML, accession_number="acc-4")
        assert self.startup and self.fund and self.biotech and self.small

    def test_exclude_pooled_funds_and_min_amount_threshold(self) -> None:
        self.assertTrue(radar.matches_filters(self.startup, exclude_pooled_funds=True, min_offering_amount=1_000_000))
        self.assertFalse(radar.matches_filters(self.fund, exclude_pooled_funds=True, min_offering_amount=1_000_000))
        # 关闭基金过滤后，基金按 totalAmountSold ($45M) 满足 >= $1M
        self.assertTrue(radar.matches_filters(self.fund, exclude_pooled_funds=False, min_offering_amount=1_000_000))
        # Indefinite 实体公司按 totalAmountSold ($2.4M) 通过 >= $1M 阈值
        self.assertTrue(radar.matches_filters(self.biotech, exclude_pooled_funds=True, min_offering_amount=1_000_000))
        # $250K 种子轮被 >= $1M 阈值拦截
        self.assertFalse(radar.matches_filters(self.small, exclude_pooled_funds=True, min_offering_amount=1_000_000))
        # 最高金额上限过滤
        self.assertFalse(radar.matches_filters(self.startup, exclude_pooled_funds=True, max_offering_amount=5_000_000))
        self.assertTrue(radar.matches_filters(self.biotech, exclude_pooled_funds=True, max_offering_amount=5_000_000))

    def test_state_industry_exemption_and_query_filters(self) -> None:
        self.assertTrue(
            radar.matches_filters(
                self.startup,
                states=["NY", "CA"],
                industry_groups=["Technology"],
                exemptions=["506(b)"],
                search_query="Eagle",
            )
        )
        self.assertFalse(radar.matches_filters(self.startup, states=["CA"]))
        self.assertFalse(radar.matches_filters(self.startup, exemptions=["506(c)"]))
        self.assertTrue(radar.matches_filters(self.biotech, exemptions=["506(c)"], industry_groups=["Biotech"]))


class TestSsrfGuardAndWebhooks(unittest.TestCase):
    """验证严格 SSRF 防护与 5 大 Webhook 通道（重点校验 DingTalk `msgtype`）格式。"""

    def test_ssrf_blocks_dangerous_urls_and_private_ips(self) -> None:
        blocked_urls = [
            "",
            "http://hooks.slack.com/services/T000/B000/XXXX",
            "ftp://hooks.slack.com/webhook",
            "https://user:secret@hooks.slack.com/services/T000/B000/XXXX",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://10.0.0.12/hook",
            "https://172.16.5.4/hook",
            "https://192.168.1.100/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/internal",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://printer.local/hook",
            "https://api.corp.internal/hook",
        ]
        for bad_url in blocked_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(ValueError):
                    radar.validate_webhook_url(bad_url, resolve_dns=False)

    def test_ssrf_blocks_dns_rebinding_to_internal_ip_and_allows_public_ip(self) -> None:
        def fake_internal_resolver(host: str, port: int, type: int = 0) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

        def fake_public_resolver(host: str, port: int, type: int = 0) -> list[Any]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("54.230.10.25", port))]

        with self.assertRaises(ValueError):
            radar.validate_webhook_url(
                "https://evil-rebind.example.com/hook",
                resolve_dns=True,
                resolver=fake_internal_resolver,
            )

        ok = radar.validate_webhook_url(
            "https://hooks.slack.com/services/T000/B000/XXXX",
            resolve_dns=True,
            resolver=fake_public_resolver,
        )
        self.assertEqual(ok, "https://hooks.slack.com/services/T000/B000/XXXX")

    def test_platform_detection_and_all_payload_formats_including_dingtalk_msgtype(self) -> None:
        self.assertEqual(radar.detect_webhook_platform("https://hooks.slack.com/services/a/b/c"), "slack")
        self.assertEqual(radar.detect_webhook_platform("https://discord.com/api/webhooks/1/2"), "discord")
        self.assertEqual(radar.detect_webhook_platform("https://open.feishu.cn/open-apis/bot/v2/hook/x"), "feishu")
        self.assertEqual(radar.detect_webhook_platform("https://oapi.dingtalk.com/robot/send?access_token=x"), "dingtalk")
        self.assertEqual(radar.detect_webhook_platform("https://contoso.webhook.office.com/webhookb2/x"), "teams")
        self.assertEqual(radar.detect_webhook_platform("https://example.com/custom-hook"), "generic")

        lead = radar.parse_form_d_xml(SAMPLE_STARTUP_FORM_D_XML, accession_number="acc-1")
        assert lead is not None
        lead["companyWebsite"] = "https://eagleai.example.com"
        lead["contactEmails"] = ["founders@eagleai.example.com"]
        lead["techSignals"] = ["Next.js", "Stripe", "PostHog"]
        summary = radar.summarize_leads([lead], mode="apify")

        # 钉钉必须严格使用 msgtype（不能误写为 msg_type）
        dingtalk = radar.format_webhook_payload("dingtalk", summary)
        self.assertEqual(dingtalk.get("msgtype"), "markdown")
        self.assertNotIn("msg_type", dingtalk)
        self.assertIn("Eagle AI Corp.", dingtalk["markdown"]["text"])
        self.assertIn("founders@eagleai.example.com", dingtalk["markdown"]["text"])

        # Slack Block Kit 载荷校验
        slack = radar.format_webhook_payload("slack", summary)
        self.assertIn("blocks", slack)
        self.assertIn("Eagle AI Corp.", json.dumps(slack))

        # Discord Embed 载荷校验
        discord = radar.format_webhook_payload("discord", summary)
        self.assertEqual(len(discord["embeds"]), 1)
        self.assertIn("Eagle AI Corp.", discord["embeds"][0]["description"])

        # 飞书交互式卡片载荷校验
        feishu = radar.format_webhook_payload("feishu", summary)
        self.assertEqual(feishu["msg_type"], "interactive")
        self.assertIn("Eagle AI Corp.", json.dumps(feishu))

        # Microsoft Teams Adaptive Card 载荷校验
        teams = radar.format_webhook_payload("teams", summary)
        self.assertEqual(teams["type"], "message")
        self.assertEqual(teams["attachments"][0]["contentType"], "application/vnd.microsoft.card.adaptive")
        self.assertEqual(teams["attachments"][0]["content"]["type"], "AdaptiveCard")
        self.assertIn("Eagle AI Corp.", json.dumps(teams))

        # 通用 JSON 载荷校验
        generic = radar.format_webhook_payload("generic", summary)
        self.assertEqual(generic["leadsCount"], 1)
        self.assertEqual(generic["mode"], "apify")


class TestApifyPayloadAndEndToEndMocks(unittest.TestCase):
    """验证 Apify Pro 模式载荷构造及本地 HTTP Mock 端到端集成（含 dry-run、去重与 302 防护）。"""

    def test_resolve_mode_and_build_apify_actor_payload(self) -> None:
        self.assertEqual(radar.resolve_execution_mode("auto", ""), "standalone")
        self.assertEqual(radar.resolve_execution_mode("auto", "apify_api_demo"), "apify")
        self.assertEqual(radar.resolve_execution_mode("standalone", "apify_api_demo"), "standalone")
        with self.assertRaises(ValueError):
            radar.resolve_execution_mode("apify", "")

        payload = radar.build_apify_actor_payload(
            search_query="AI",
            days_back=7,
            include_amendments=False,
            min_offering_amount=1_000_000,
            max_offering_amount=50_000_000,
            industry_groups=["Technology", "Biotechnology"],
            exclude_pooled_funds=True,
            states=["ca", "ny"],
            exemptions=["506(b)", "506(c)"],
            enrich_company_website=True,
            skip_previous_filings=True,
            dedup_list_name="vc-daily/alerts",
            max_results=25,
        )
        self.assertEqual(payload["mode"], "form_d_leads")
        self.assertEqual(payload["searchQuery"], "AI")
        self.assertEqual(payload["daysBack"], 7)
        self.assertEqual(payload["minOfferingAmount"], 1_000_000)
        self.assertEqual(payload["maxOfferingAmount"], 50_000_000)
        self.assertEqual(payload["states"], ["CA", "NY"])
        self.assertEqual(payload["industryGroups"], ["Technology", "Biotechnology"])
        self.assertTrue(payload["excludePooledFunds"])
        self.assertTrue(payload["enrichCompanyWebsite"])
        self.assertTrue(payload["skipPreviousFilings"])
        self.assertEqual(payload["dedupListName"], "vc-daily_alerts")
        self.assertEqual(payload["maxResults"], 25)

    def test_end_to_end_standalone_and_apify_with_local_mock_server(self) -> None:
        recorded: dict[str, Any] = {"webhooks": [], "apify_requests": [], "sec_paths": []}

        class MockHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                recorded["sec_paths"].append(self.path)
                base_url = f"http://127.0.0.1:{self.server.server_port}"
                if self.path.startswith("/atom"):
                    atom = f"""<?xml version="1.0" encoding="ISO-8859-1" ?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry>
  <title>D - Eagle AI Corp. (0002172715) (Filer)</title>
  <link rel="alternate" type="text/html" href="{base_url}/filing1/0000950157-26-001397-index.htm"/>
  <summary type="html">&lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0000950157-26-001397</summary>
  <category term="D"/>
</entry>
<entry>
  <title>D - WndrCo Holdings HRX LP (0002158573) (Filer)</title>
  <link rel="alternate" type="text/html" href="{base_url}/filing2/0002158573-26-000001-index.htm"/>
  <summary type="html">&lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0002158573-26-000001 &lt;br&gt;Item 3C: Section 3(c)</summary>
  <category term="D"/>
</entry>
<entry>
  <title>D - Fundbox BioLabs, Inc. (0002190011) (Filer)</title>
  <link rel="alternate" type="text/html" href="{base_url}/filing3/0002190011-26-000001-index.htm"/>
  <summary type="html">&lt;b&gt;Filed:&lt;/b&gt; 2026-12-31 &lt;b&gt;AccNo:&lt;/b&gt; 0002190011-26-000001</summary>
  <category term="D"/>
</entry>
</feed>""".encode("latin-1")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/atom+xml")
                    self.end_headers()
                    self.wfile.write(atom)
                    return

                if self.path == "/filing1/primary_doc.xml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.end_headers()
                    self.wfile.write(SAMPLE_STARTUP_FORM_D_XML.encode("utf-8"))
                    return

                # 模拟 filing3 默认 primary_doc.xml 404，测试自动回退 index.json 定位 alt_form_d.xml
                if self.path == "/filing3/primary_doc.xml":
                    self.send_response(404)
                    self.end_headers()
                    return
                if self.path == "/filing3/index.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps({"directory": {"item": [{"name": "alt_form_d.xml"}]}}).encode("utf-8")
                    )
                    return
                if self.path == "/filing3/alt_form_d.xml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.end_headers()
                    self.wfile.write(SAMPLE_INDEFINITE_BIOTECH_XML.encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                if self.path.startswith("/v2/acts/kkhome~sec-edgar-funding-leads/run-sync-get-dataset-items"):
                    recorded["apify_requests"].append(
                        {
                            "auth": self.headers.get("Authorization"),
                            "payload": json.loads(raw_body),
                        }
                    )
                    resp_items = [
                        {
                            "accessionNumber": "0000950157-26-001397",
                            "cik": "0002172715",
                            "companyName": "Eagle AI Corp.",
                            "totalOfferingAmount": 12500000,
                            "totalAmountSold": 9200000,
                            "exemptions": ["Rule 506(b)"],
                            "industryGroup": "Other Technology",
                            "city": "New York",
                            "state": "NY",
                            "executiveNames": ["Patrick Colangelo"],
                            "companyWebsite": "https://eagleai.example.com",
                            "contactEmails": ["hello@eagleai.example.com"],
                            "techSignals": ["Next.js", "Stripe"],
                            "filingUrl": "https://www.sec.gov/Archives/edgar/data/2172715/000095015726001397/primary_doc.xml",
                        }
                    ]
                    self.send_response(201)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(resp_items).encode("utf-8"))
                    return

                if self.path == "/webhook/dingtalk":
                    recorded["webhooks"].append(json.loads(raw_body))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"errcode":0,"errmsg":"ok"}')
                    return

                if self.path == "/webhook/redirect-ssrf":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                    return

                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                state_path = os.path.join(tmpdir, "state.json")
                out_path = os.path.join(tmpdir, "report.md")

                # 1. Standalone dry-run：不发 Webhook、不写状态文件，且验证 Item 3C 前置剪枝与 404 回退 index.json
                dry_res = radar.run_sec_radar(
                    mode="standalone",
                    sec_user_agent="TestRadar/1.0 (test@example.com)",
                    min_offering_amount=1_000_000,
                    exclude_pooled_funds=True,
                    webhook_url=f"{base}/webhook/dingtalk",
                    webhook_platform="dingtalk",
                    state_file=state_path,
                    output_file=out_path,
                    dry_run=True,
                    atom_url_override=f"{base}/atom",
                    max_rps=8.0,
                    _allow_test_http=True,
                )
                self.assertEqual(dry_res["status"], "dry_run")
                self.assertEqual(dry_res["leadsCount"], 2)
                self.assertFalse(dry_res["notified"])
                self.assertEqual(len(recorded["webhooks"]), 0)
                self.assertFalse(os.path.exists(state_path))
                self.assertTrue(os.path.exists(out_path))
                # 验证 filing2 (Item 3C) 未发 XML 请求就被前置剪枝
                self.assertNotIn("/filing2/primary_doc.xml", recorded["sec_paths"])
                self.assertIn("/filing3/index.json", recorded["sec_paths"])
                self.assertEqual(dry_res["webhookPayload"]["msgtype"], "markdown")

                # 2. Standalone 实发告警 + 本地状态去重验证
                live_res = radar.run_sec_radar(
                    mode="standalone",
                    sec_user_agent="TestRadar/1.0 (test@example.com)",
                    min_offering_amount=1_000_000,
                    exclude_pooled_funds=True,
                    webhook_url=f"{base}/webhook/dingtalk",
                    webhook_platform="dingtalk",
                    state_file=state_path,
                    dry_run=False,
                    atom_url_override=f"{base}/atom",
                    max_rps=8.0,
                    _allow_test_http=True,
                )
                self.assertEqual(live_res["status"], "notified")
                self.assertTrue(live_res["notified"])
                self.assertEqual(len(recorded["webhooks"]), 1)
                self.assertEqual(recorded["webhooks"][0]["msgtype"], "markdown")

                # 再次运行应被本地 state 文件 100% 去重并静默跳过
                dedup_res = radar.run_sec_radar(
                    mode="standalone",
                    sec_user_agent="TestRadar/1.0 (test@example.com)",
                    min_offering_amount=1_000_000,
                    exclude_pooled_funds=True,
                    webhook_url=f"{base}/webhook/dingtalk",
                    webhook_platform="dingtalk",
                    state_file=state_path,
                    dry_run=False,
                    atom_url_override=f"{base}/atom",
                    max_rps=8.0,
                    _allow_test_http=True,
                )
                self.assertEqual(dedup_res["status"], "silent")
                self.assertEqual(dedup_res["leadsCount"], 0)
                self.assertEqual(len(recorded["webhooks"]), 1)

                # 3. Apify Pro 模式自动激活 + Bearer Token 校验 + 富化字段渲染
                apify_res = radar.run_sec_radar(
                    mode="auto",
                    apify_token="apify_api_test_secret_token",
                    min_offering_amount=1_000_000,
                    exclude_pooled_funds=True,
                    enrich_company_website=True,
                    webhook_url=f"{base}/webhook/dingtalk",
                    webhook_platform="dingtalk",
                    dry_run=True,
                    api_base=f"{base}/v2",
                    _allow_test_http=True,
                )
                self.assertEqual(apify_res["mode"], "apify")
                self.assertEqual(apify_res["leadsCount"], 1)
                self.assertEqual(len(recorded["apify_requests"]), 1)
                self.assertEqual(recorded["apify_requests"][0]["auth"], "Bearer apify_api_test_secret_token")
                self.assertTrue(recorded["apify_requests"][0]["payload"]["enrichCompanyWebsite"])
                self.assertIn("hello@eagleai.example.com", apify_res["markdown"])

                # 4. 验证 Webhook 302 跳转内网被禁止重定向处理器拦截
                with self.assertRaises(RuntimeError):
                    radar.send_webhook_alert(
                        f"{base}/webhook/redirect-ssrf",
                        {"msgtype": "markdown", "markdown": {"title": "t", "text": "x"}},
                        max_retries=0,
                        _allow_test_http=True,
                    )

                # 5. 验证 CLI 入口（JSON 输出）与 GitHub Actions Step Summary / Outputs 写入
                summary_file = os.path.join(tmpdir, "gh_summary.md")
                output_file = os.path.join(tmpdir, "gh_output.txt")
                old_env = {
                    "APIFY_API_BASE": os.environ.get("APIFY_API_BASE"),
                    "GITHUB_STEP_SUMMARY": os.environ.get("GITHUB_STEP_SUMMARY"),
                    "GITHUB_OUTPUT": os.environ.get("GITHUB_OUTPUT"),
                }
                try:
                    os.environ["APIFY_API_BASE"] = f"{base}/v2"
                    os.environ["GITHUB_STEP_SUMMARY"] = summary_file
                    os.environ["GITHUB_OUTPUT"] = output_file
                    stdout_buf = io.StringIO()
                    stderr_buf = io.StringIO()
                    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                        exit_code = radar.main(
                            [
                                "--mode",
                                "apify",
                                "--apify-token",
                                "apify_api_cli_token",
                                "--min-amount",
                                "1000000",
                                "--output-format",
                                "json",
                                "--dry-run",
                            ]
                        )
                    self.assertEqual(exit_code, 0)
                    cli_json = json.loads(stdout_buf.getvalue())
                    self.assertEqual(cli_json["leadsCount"], 1)
                    self.assertEqual(cli_json["mode"], "apify")
                    self.assertIn("DRY_RUN", stderr_buf.getvalue())
                    self.assertIn("Eagle AI Corp.", Path(summary_file).read_text(encoding="utf-8"))
                    gh_out = Path(output_file).read_text(encoding="utf-8")
                    self.assertIn("leads_count=1", gh_out)
                    self.assertIn("mode=apify", gh_out)
                    self.assertIn("notified=false", gh_out)
                finally:
                    for key, prev in old_env.items():
                        if prev is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = prev
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
