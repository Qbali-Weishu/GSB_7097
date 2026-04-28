#!/usr/bin/env python3
"""
邮件头安全分析工具 - 纯本地运行，不进行外部DNS查询
功能：解析.eml文件，分析Received链、From、Reply-To、认证结果，输出可疑度评分
"""

import email
import email.policy
import re
import argparse
import json
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum
from collections import OrderedDict


class AuthStatus(Enum):
    """认证状态枚举"""
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    UNKNOWN = "unknown"


@dataclass
class SPFResult:
    """SPF认证结果"""
    status: AuthStatus
    reason: str = ""
    client_ip: str = ""
    envelope_from: str = ""
    domain: str = ""
    source: str = "header"  # "header" 或 "local_config"


@dataclass
class DKIMResult:
    """DKIM认证结果"""
    status: AuthStatus
    reason: str = ""
    domain: str = ""
    selector: str = ""
    source: str = "header"  # "header" 或 "local_config"


@dataclass
class DMARCResult:
    """DMARC认证结果"""
    status: AuthStatus
    reason: str = ""
    from_domain: str = ""
    policy: str = ""
    source: str = "header"  # "header" 或 "local_config"


@dataclass
class AuthResults:
    """综合认证结果"""
    spf: Optional[SPFResult] = None
    dkim: List[DKIMResult] = field(default_factory=list)
    dmarc: Optional[DMARCResult] = None
    raw_results: List[str] = field(default_factory=list)


@dataclass
class ReceivedHop:
    """Received链中的一跳"""
    raw_header: str
    from_host: str = ""
    from_ip: str = ""
    ip_type: str = ""  # "ipv4" 或 "ipv6"
    by_host: str = ""
    protocol: str = ""
    timestamp: str = ""
    id: str = ""


@dataclass
class SuspiciousIndicator:
    """可疑指标"""
    category: str
    description: str
    severity: str  # "high", "medium", "low"
    evidence: str
    score_deduction: int
    unique_key: str = ""  # 用于去重的唯一键


@dataclass
class AnalysisResult:
    """分析结果"""
    basic_info: Dict[str, Any] = field(default_factory=dict)
    received_chain: List[ReceivedHop] = field(default_factory=list)
    auth_results: AuthResults = field(default_factory=AuthResults)
    suspicious_indicators: List[SuspiciousIndicator] = field(default_factory=list)
    risk_score: int = 100  # 100分表示最安全，0表示最危险
    risk_level: str = "UNKNOWN"


@dataclass
class KeywordConfig:
    """关键词配置"""
    keyword: str
    severity: str  # "high", "medium", "low"
    category: str  # "urgent", "action", "account", "security"
    score_deduction: int


class EmailHeaderAnalyzer:
    """邮件头安全分析器"""
    
    # 扩充后的已知邮件服务提供商域名（用于识别伪造）
    KNOWN_MAIL_PROVIDERS = [
        # Google
        "gmail.com", "googlemail.com",
        
        # Microsoft
        "outlook.com", "hotmail.com", "live.com", "msn.com",
        "microsoft.com", "office365.com",
        
        # Yahoo
        "yahoo.com", "yahoo.co.jp", "yahoo.co.uk", "yahoo.fr",
        "yahoo.de", "yahoo.es", "yahoo.it",
        
        # Apple
        "icloud.com", "me.com", "mac.com",
        
        # 中国邮箱
        "qq.com", "foxmail.com",
        "163.com", "126.com", "yeah.net",
        "sina.com", "sina.cn", "sina.com.cn",
        "sohu.com", "sohu.net",
        "139.com",
        "aliyun.com", "alibaba.com",
        "tom.com", "vip.tom.com",
        "21cn.com",
        "eyou.com",
        "china.com",
        "citiz.net",
        
        # 国际知名邮箱
        "protonmail.com", "proton.me",
        "tutanota.com", "tutanota.de",
        "gmx.com", "gmx.de", "gmx.net",
        "web.de",
        "mail.com",
        "zoho.com",
        "aol.com",
        "comcast.net",
        "verizon.net",
        "att.net",
        "bellsouth.net",
        "charter.net",
        "cox.net",
        "earthlink.net",
        "juno.com",
        "mindspring.com",
        "netscape.net",
        "rcn.com",
        "roadrunner.com",
        "rr.com",
        "swbell.net",
        "twc.com",
        "windstream.net",
        
        # 企业邮箱服务
        "google.com", "googleapps.com",
        "outlook365.com",
        "exchange.microsoft.com",
        "zendesk.com",
        "freshdesk.com",
        "intercom.com",
        "mailchimp.com",
        "sendgrid.com",
        "mailgun.com",
        "postmarkapp.com",
        "sparkpost.com",
        
        # 其他知名域名
        "paypal.com",
        "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr",
        "ebay.com", "ebay.co.uk",
        "facebook.com", "fb.com",
        "twitter.com", "x.com",
        "linkedin.com",
        "instagram.com",
        "whatsapp.com",
        "telegram.org",
        "discord.com",
        "slack.com",
        "teams.microsoft.com",
        "zoom.us",
        "dropbox.com",
        "box.com",
        "onedrive.com",
        "google Drive.com",
        "appleid.apple.com",
        "id.apple.com"
    ]
    
    # 分离的中英文关键词，带权重
    # 高危关键词：直接涉及账户安全、密码、资金等
    HIGH_RISK_KEYWORDS_EN = [
        "password", "passwd", "pwd",
        "credit card", "card number", "debit card", "bank account",
        "social security", "ssn", "personal info", "date of birth",
        "urgent action required", "immediately", "critical alert",
        "suspend", "suspension", "terminate", "closure",
        "verify your identity", "confirm your account", "login now",
        "security alert", "unusual activity", "unauthorized access"
    ]
    
    HIGH_RISK_KEYWORDS_CN = [
        "密码", "口令",
        "信用卡", "银行卡", "卡号", "银行账户", "账户余额",
        "身份证", "社保", "个人信息", "出生日期",
        "紧急", "立即", "马上", "紧急处理",
        "停用", "冻结", "注销", "终止", "关闭",
        "验证身份", "确认账户", "立即登录", "紧急登录",
        "安全警报", "异常活动", "未授权访问", "账户异常"
    ]
    
    # 中危关键词：涉及一般账户操作
    MEDIUM_RISK_KEYWORDS_EN = [
        "verify", "verification", "confirm", "confirmation",
        "update", "upgrade", "review", "check",
        "action required", "please update", "important notice",
        "login", "sign in", "log in",
        "account", "profile", "settings", "billing",
        "limited", "restricted", "warning", "alert"
    ]
    
    MEDIUM_RISK_KEYWORDS_CN = [
        "验证", "确认",
        "更新", "升级", "检查", "查看",
        "需要操作", "请更新", "重要通知",
        "登录", "登入",
        "账户", "个人资料", "设置", "账单",
        "限制", "受限", "警告", "提醒"
    ]
    
    # 低危关键词：一般性的提醒
    LOW_RISK_KEYWORDS_EN = [
        "notification", "notice", "message", "email",
        "click here", "click link", "follow link",
        "security", "safe", "protect"
    ]
    
    LOW_RISK_KEYWORDS_CN = [
        "通知", "消息", "邮件",
        "点击这里", "点击链接", "查看详情",
        "安全", "保护"
    ]
    
    # 动态IP检测模式（增强版）
    DYNAMIC_IP_PATTERNS = [
        # 包含特定关键词的模式
        r'dynamic', r'dhcp', r'ppp', r'pppoe', r'dialup', r'pool',
        r'cpe-', r'client-', r'user-', r'broadband', r'adsl', r'vdsl',
        r'cable', r'dsl', r'fios', r'xfinity', r'comcast', r'charter',
        r'ip-', r'host-', r'node-', r'cust-', r'sub-',
        
        # ISP特定模式
        r'rr\.com', r'roadrunner', r'cox\.net', r'att\.net',
        r'verizon\.net', r'bellsouth', r'swbell', r'sbcglobal',
        
        # 数字前缀模式（如 192-168-1-1 或 192.168.1.1.）
        r'^\d{1,3}[-\.]\d{1,3}[-\.]\d{1,3}[-\.]\d{1,3}',
        r'\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}',
        
        # 中国ISP模式
        r'139\.com', r'189\.cn', r'uninet', r'unicom', r'cmcc',
        r'chinanet', r'cnc', r'ctc', r'gd\.163\.com'
    ]
    
    def __init__(self, spf_config: Dict = None, dkim_config: Dict = None, dmarc_config: Dict = None):
        """
        初始化分析器
        
        Args:
            spf_config: SPF验证配置（用于本地模拟验证，不进行DNS查询）
                格式示例：
                {
                    "domains": {
                        "company.com": {
                            "allowed_ips": ["192.168.1.0/24", "10.0.0.1"],
                            "allowed_includes": ["spf.google.com"],
                            "default_action": "deny"  # "allow", "deny", "softfail", "neutral"
                        }
                    }
                }
            dkim_config: DKIM验证配置
                格式示例：
                {
                    "domains": {
                        "company.com": {
                            "selectors": {
                                "default": {
                                    "public_key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...",
                                    "status": "valid"  # "valid", "revoked", "expired"
                                }
                            }
                        }
                    }
                }
            dmarc_config: DMARC验证配置
                格式示例：
                {
                    "domains": {
                        "company.com": {
                            "policy": "quarantine",  # "none", "quarantine", "reject"
                            "spf_align": "relaxed",   # "relaxed", "strict"
                            "dkim_align": "relaxed"   # "relaxed", "strict"
                        }
                    }
                }
        """
        self.spf_config = spf_config or {}
        self.dkim_config = dkim_config or {}
        self.dmarc_config = dmarc_config or {}
        
    def analyze(self, eml_path: str) -> AnalysisResult:
        """
        分析.eml文件
        
        Args:
            eml_path: .eml文件路径
            
        Returns:
            AnalysisResult: 分析结果
        """
        with open(eml_path, 'rb') as f:
            msg = email.message_from_binary_file(f, policy=email.policy.default)
        
        result = AnalysisResult()
        
        result.basic_info = self._extract_basic_info(msg)
        
        result.received_chain = self._analyze_received_chain(msg)
        
        result.auth_results = self._analyze_auth_results(msg, result.basic_info, result.received_chain)
        
        result.suspicious_indicators = self._detect_suspicious_indicators(
            result.basic_info, 
            result.received_chain, 
            result.auth_results,
            msg
        )
        
        result.risk_score, result.risk_level = self._calculate_risk_score(result.suspicious_indicators)
        
        return result
    
    def _extract_basic_info(self, msg: email.message.Message) -> Dict[str, Any]:
        """提取基本邮件信息"""
        info = OrderedDict()
        
        subject = msg.get('Subject', '')
        if isinstance(subject, str):
            info['Subject'] = subject
        else:
            info['Subject'] = str(subject) if subject else ""
        
        from_header = msg.get('From', '')
        info['From'] = str(from_header) if from_header else ""
        info['From_Domain'] = self._extract_domain_from_address(info['From'])
        
        reply_to = msg.get('Reply-To', '')
        info['Reply-To'] = str(reply_to) if reply_to else ""
        info['Reply-To_Domain'] = self._extract_domain_from_address(info['Reply-To'])
        
        to_header = msg.get('To', '')
        info['To'] = str(to_header) if to_header else ""
        
        date = msg.get('Date', '')
        info['Date'] = str(date) if date else ""
        
        message_id = msg.get('Message-ID', '')
        info['Message-ID'] = str(message_id) if message_id else ""
        
        return_path = msg.get('Return-Path', '')
        info['Return-Path'] = str(return_path) if return_path else ""
        info['Return-Path_Domain'] = self._extract_domain_from_address(info['Return-Path'])
        
        x_mailer = msg.get('X-Mailer', '')
        info['X-Mailer'] = str(x_mailer) if x_mailer else ""
        
        x_originating_ip = msg.get('X-Originating-IP', '')
        info['X-Originating-IP'] = str(x_originating_ip) if x_originating_ip else ""
        
        return info
    
    def _extract_domain_from_address(self, address: str) -> str:
        """从邮件地址中提取域名"""
        if not address:
            return ""
        
        match = re.search(r'@([a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z]{2,})', address)
        if match:
            return match.group(1).lower()
        return ""
    
    def _extract_ip_address(self, text: str) -> Tuple[str, str]:
        """
        提取IP地址，支持IPv4和IPv6
        
        Returns:
            Tuple[str, str]: (ip_address, ip_type) ip_type为"ipv4"或"ipv6"
        """
        ipv6_patterns = [
            r'\[IPv6:([0-9a-fA-F:.]+)\]',
            r'\[([0-9a-fA-F]*:[0-9a-fA-F:.]+)\]',
        ]
        
        for pattern in ipv6_patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                ipv6 = match.group(1)
                if self._is_valid_ipv6(ipv6):
                    return ipv6, "ipv6"
        
        ipv4_patterns = [
            r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]',
            r'client-ip\s*=\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
            r'IP\s*[:=]\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        ]
        
        for pattern in ipv4_patterns:
            match = re.search(pattern, text)
            if match:
                ipv4 = match.group(1)
                if self._is_valid_ipv4(ipv4):
                    return ipv4, "ipv4"
        
        loose_ipv4 = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', text)
        if loose_ipv4 and self._is_valid_ipv4(loose_ipv4.group(1)):
            return loose_ipv4.group(1), "ipv4"
        
        return "", ""
    
    def _is_valid_ipv4(self, ip: str) -> bool:
        """验证是否为有效的IPv4地址"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        
        for part in parts:
            try:
                num = int(part)
                if num < 0 or num > 255:
                    return False
            except ValueError:
                return False
        
        return True
    
    def _is_valid_ipv6(self, ip: str) -> bool:
        """验证是否为有效的IPv6地址（简化版）"""
        if ':' not in ip:
            return False
        
        groups = ip.split(':')
        
        if '' in groups:
            empty_count = groups.count('')
            if empty_count > 1:
                return False
            if groups[0] == '' and groups[1] == '':
                pass
            elif groups[-1] == '' and groups[-2] == '':
                pass
            elif '' in groups:
                pass
            else:
                return False
        
        valid_groups = 0
        for group in groups:
            if group == '':
                continue
            if '.' in group:
                parts = group.split('.')
                if len(parts) != 4:
                    return False
                for part in parts:
                    try:
                        num = int(part)
                        if num < 0 or num > 255:
                            return False
                    except ValueError:
                        return False
                valid_groups += 2
            else:
                try:
                    if len(group) > 4:
                        return False
                    int(group, 16)
                    valid_groups += 1
                except ValueError:
                    return False
        
        return valid_groups <= 8
    
    def _analyze_received_chain(self, msg: email.message.Message) -> List[ReceivedHop]:
        """分析Received链"""
        received_headers = msg.get_all('Received', [])
        hops = []
        
        for header in reversed(received_headers):
            hop = ReceivedHop(raw_header=header)
            
            from_match = re.search(r'from\s+([^\s;(]+)', header, re.IGNORECASE)
            if from_match:
                hop.from_host = from_match.group(1)
            
            hop.from_ip, hop.ip_type = self._extract_ip_address(header)
            
            by_match = re.search(r'by\s+([^\s;(]+)', header, re.IGNORECASE)
            if by_match:
                hop.by_host = by_match.group(1)
            
            proto_match = re.search(r'with\s+([A-Za-z0-9\-]+)', header)
            if proto_match:
                hop.protocol = proto_match.group(1)
            
            id_match = re.search(r'\bid\s+([^\s;]+)', header, re.IGNORECASE)
            if id_match:
                hop.id = id_match.group(1)
            
            timestamp_match = re.search(r';\s*(.*?)\s*$', header)
            if timestamp_match:
                hop.timestamp = timestamp_match.group(1).strip()
            
            hops.append(hop)
        
        return hops
    
    def _merge_authentication_results(self, headers: List[str]) -> str:
        """
        按顺序合并多个Authentication-Results头
        
        按照RFC 5451，多个Authentication-Results头应该按接收顺序处理
        最新的（最上面的）头包含最完整的认证结果
        """
        if not headers:
            return ""
        
        merged_parts = []
        methods_seen = set()
        
        for header in headers:
            header_str = str(header)
            
            mta_match = re.search(r'^([^;]+);', header_str)
            if mta_match and not merged_parts:
                merged_parts.append(mta_match.group(1).strip() + ";")
            
            results_part = header_str
            if mta_match:
                results_part = header_str[len(mta_match.group(0)):].strip()
            
            methods = ['spf', 'dkim', 'dmarc', 'auth', 'smtp', 'iprev', 'compauth']
            
            for method in methods:
                pattern = rf'\b{method}\s*=\s*[^;\s]+(?:\s+[^;]+)*'
                matches = re.finditer(pattern, results_part, re.IGNORECASE)
                
                for match in matches:
                    result_str = match.group(0)
                    result_lower = result_str.lower()
                    
                    if method == 'dkim':
                        key = result_lower
                        if key not in methods_seen:
                            methods_seen.add(key)
                            merged_parts.append(result_str)
                    else:
                        if method not in methods_seen:
                            methods_seen.add(method)
                            merged_parts.append(result_str)
        
        if len(merged_parts) > 1:
            return merged_parts[0] + " " + " ".join(merged_parts[1:])
        elif merged_parts:
            return merged_parts[0]
        
        return " ".join([str(h) for h in headers])
    
    def _analyze_auth_results(
        self, 
        msg: email.message.Message,
        basic_info: Dict[str, Any],
        received_chain: List[ReceivedHop]
    ) -> AuthResults:
        """分析认证结果（SPF、DKIM、DMARC）"""
        results = AuthResults()
        
        auth_headers = msg.get_all('Authentication-Results', [])
        results.raw_results = [str(h) for h in auth_headers]
        
        merged_auth_header = self._merge_authentication_results(auth_headers)
        
        if merged_auth_header:
            header_str = merged_auth_header.lower()
            
            spf_match = re.search(r'spf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)', header_str)
            if spf_match:
                status_str = spf_match.group(1)
                status = AuthStatus(status_str)
                
                client_ip = ""
                envelope_from = ""
                domain = ""
                
                ip_match = re.search(r'client-ip\s*=\s*([^\s;]+)', header_str)
                if ip_match:
                    client_ip = ip_match.group(1)
                
                env_match = re.search(r'envelope-from\s*=\s*([^\s;]+)', header_str)
                if env_match:
                    envelope_from = env_match.group(1)
                
                domain_match = re.search(r'helo\s*=\s*([^\s;]+)|smtp\.mailfrom\s*=\s*[^@]+@([^\s;]+)', header_str)
                if domain_match:
                    domain = domain_match.group(1) or domain_match.group(2) or ""
                
                results.spf = SPFResult(
                    status=status,
                    client_ip=client_ip,
                    envelope_from=envelope_from,
                    domain=domain,
                    source="header"
                )
            
            dkim_matches = re.finditer(r'dkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)', header_str)
            for dkim_match in dkim_matches:
                status_str = dkim_match.group(1)
                status = AuthStatus(status_str)
                
                domain = ""
                selector = ""
                
                dkim_context = header_str[dkim_match.start():]
                
                domain_match = re.search(r'header\.d\s*=\s*([^\s;]+)', dkim_context)
                if domain_match:
                    domain = domain_match.group(1)
                
                selector_match = re.search(r'header\.s\s*=\s*([^\s;]+)', dkim_context)
                if selector_match:
                    selector = selector_match.group(1)
                
                results.dkim.append(DKIMResult(
                    status=status,
                    domain=domain,
                    selector=selector,
                    source="header"
                ))
            
            dmarc_match = re.search(r'dmarc\s*=\s*(pass|fail|none)', header_str)
            if dmarc_match:
                status_str = dmarc_match.group(1)
                status = AuthStatus(status_str)
                
                from_domain = ""
                policy = ""
                
                dmarc_context = header_str[dmarc_match.start():]
                
                from_match = re.search(r'header\.from\s*=\s*([^\s;]+)', dmarc_context)
                if from_match:
                    from_domain = from_match.group(1)
                
                policy_match = re.search(r'policy\s*=\s*(none|quarantine|reject)', dmarc_context)
                if policy_match:
                    policy = policy_match.group(1)
                
                results.dmarc = DMARCResult(
                    status=status,
                    from_domain=from_domain,
                    policy=policy,
                    source="header"
                )
        
        if not results.spf:
            received_spf = msg.get('Received-SPF', '')
            if received_spf:
                received_spf_lower = str(received_spf).lower()
                if 'pass' in received_spf_lower:
                    status = AuthStatus.PASS
                elif 'fail' in received_spf_lower or 'hardfail' in received_spf_lower:
                    status = AuthStatus.FAIL
                elif 'softfail' in received_spf_lower:
                    status = AuthStatus.SOFTFAIL
                elif 'neutral' in received_spf_lower:
                    status = AuthStatus.NEUTRAL
                else:
                    status = AuthStatus.NONE
                
                results.spf = SPFResult(
                    status=status,
                    reason=str(received_spf),
                    source="header"
                )
        
        results = self._perform_local_auth_verification(
            results, 
            basic_info, 
            received_chain
        )
        
        return results
    
    def _perform_local_auth_verification(
        self, 
        results: AuthResults,
        basic_info: Dict[str, Any],
        received_chain: List[ReceivedHop]
    ) -> AuthResults:
        """
        使用本地配置参数进行SPF、DKIM、DMARC验证
        """
        from_domain = basic_info.get('From_Domain', '')
        return_path_domain = basic_info.get('Return-Path_Domain', '')
        
        client_ip = ""
        if received_chain:
            for hop in received_chain:
                if hop.from_ip:
                    client_ip = hop.from_ip
                    break
        
        if self.spf_config and 'domains' in self.spf_config:
            spf_domains = self.spf_config['domains']
            
            check_domains = []
            if return_path_domain:
                check_domains.append(return_path_domain)
            if from_domain and from_domain not in check_domains:
                check_domains.append(from_domain)
            
            for domain in check_domains:
                if domain in spf_domains:
                    domain_config = spf_domains[domain]
                    allowed_ips = domain_config.get('allowed_ips', [])
                    default_action = domain_config.get('default_action', 'deny')
                    
                    ip_allowed = False
                    if client_ip:
                        for allowed in allowed_ips:
                            if self._ip_matches(client_ip, allowed):
                                ip_allowed = True
                                break
                    
                    if ip_allowed:
                        local_spf_status = AuthStatus.PASS
                        local_spf_reason = f"本地配置: IP {client_ip} 被允许发送 {domain} 的邮件"
                    else:
                        if default_action == 'allow':
                            local_spf_status = AuthStatus.NEUTRAL
                            local_spf_reason = f"本地配置: 默认允许 (neutral)"
                        elif default_action == 'softfail':
                            local_spf_status = AuthStatus.SOFTFAIL
                            local_spf_reason = f"本地配置: IP {client_ip} 未被显式允许 (softfail)"
                        else:
                            local_spf_status = AuthStatus.FAIL
                            local_spf_reason = f"本地配置: IP {client_ip} 未被允许发送 {domain} 的邮件"
                    
                    if not results.spf or results.spf.status == AuthStatus.NONE:
                        results.spf = SPFResult(
                            status=local_spf_status,
                            reason=local_spf_reason,
                            client_ip=client_ip,
                            domain=domain,
                            source="local_config"
                        )
                    break
        
        if self.dkim_config and 'domains' in self.dkim_config:
            dkim_domains = self.dkim_config['domains']
            
            if from_domain in dkim_domains:
                domain_config = dkim_domains[from_domain]
                selectors = domain_config.get('selectors', {})
                
                for selector_name, selector_config in selectors.items():
                    public_key_status = selector_config.get('status', 'valid')
                    
                    if public_key_status == 'revoked':
                        dkim_status = AuthStatus.FAIL
                        dkim_reason = f"本地配置: DKIM选择器 {selector_name} 已被吊销"
                    elif public_key_status == 'expired':
                        dkim_status = AuthStatus.FAIL
                        dkim_reason = f"本地配置: DKIM选择器 {selector_name} 已过期"
                    elif public_key_status == 'valid':
                        dkim_status = AuthStatus.PASS
                        dkim_reason = f"本地配置: DKIM选择器 {selector_name} 有效"
                    else:
                        dkim_status = AuthStatus.NEUTRAL
                        dkim_reason = f"本地配置: DKIM选择器 {selector_name} 状态未知"
                    
                    existing_selector = any(
                        d for d in results.dkim 
                        if d.selector == selector_name and d.domain == from_domain
                    )
                    
                    if not existing_selector:
                        results.dkim.append(DKIMResult(
                            status=dkim_status,
                            reason=dkim_reason,
                            domain=from_domain,
                            selector=selector_name,
                            source="local_config"
                        ))
        
        if self.dmarc_config and 'domains' in self.dmarc_config:
            dmarc_domains = self.dmarc_config['domains']
            
            if from_domain in dmarc_domains:
                domain_config = dmarc_domains[from_domain]
                policy = domain_config.get('policy', 'none')
                spf_align = domain_config.get('spf_align', 'relaxed')
                dkim_align = domain_config.get('dkim_align', 'relaxed')
                
                spf_pass = False
                if results.spf and results.spf.status == AuthStatus.PASS:
                    if spf_align == 'strict':
                        spf_pass = (results.spf.domain == from_domain)
                    else:
                        spf_pass = self._domains_aligned(results.spf.domain, from_domain)
                
                dkim_pass = False
                for dkim in results.dkim:
                    if dkim.status == AuthStatus.PASS:
                        if dkim_align == 'strict':
                            if dkim.domain == from_domain:
                                dkim_pass = True
                                break
                        else:
                            if self._domains_aligned(dkim.domain, from_domain):
                                dkim_pass = True
                                break
                
                if spf_pass or dkim_pass:
                    dmarc_status = AuthStatus.PASS
                    dmarc_reason = f"本地配置: DMARC通过 (SPF对齐: {spf_pass}, DKIM对齐: {dkim_pass})"
                else:
                    dmarc_status = AuthStatus.FAIL
                    dmarc_reason = f"本地配置: DMARC失败 (SPF对齐: {spf_pass}, DKIM对齐: {dkim_pass})"
                
                if not results.dmarc or results.dmarc.source == "header":
                    results.dmarc = DMARCResult(
                        status=dmarc_status,
                        reason=dmarc_reason,
                        from_domain=from_domain,
                        policy=policy,
                        source="local_config"
                    )
        
        return results
    
    def _ip_matches(self, client_ip: str, allowed_pattern: str) -> bool:
        """
        检查客户端IP是否匹配允许的模式
        支持: 单个IP (192.168.1.1), CIDR (192.168.1.0/24)
        """
        if '/' in allowed_pattern:
            return self._ip_in_cidr(client_ip, allowed_pattern)
        else:
            return client_ip == allowed_pattern
    
    def _ip_in_cidr(self, ip: str, cidr: str) -> bool:
        """
        检查IP是否在CIDR范围内（简化实现，不依赖外部库）
        """
        try:
            if '.' in ip and '/' in cidr:
                ip_parts = [int(p) for p in ip.split('.')]
                if len(ip_parts) != 4:
                    return False
                
                network, prefix_len = cidr.split('/')
                prefix_len = int(prefix_len)
                
                network_parts = [int(p) for p in network.split('.')]
                if len(network_parts) != 4:
                    return False
                
                ip_int = (ip_parts[0] << 24) | (ip_parts[1] << 16) | (ip_parts[2] << 8) | ip_parts[3]
                network_int = (network_parts[0] << 24) | (network_parts[1] << 16) | (network_parts[2] << 8) | network_parts[3]
                
                if prefix_len == 0:
                    return True
                elif prefix_len >= 32:
                    return ip_int == network_int
                
                mask = (0xFFFFFFFF << (32 - prefix_len)) & 0xFFFFFFFF
                return (ip_int & mask) == (network_int & mask)
        except (ValueError, IndexError):
            pass
        
        return False
    
    def _domains_aligned(self, domain1: str, domain2: str) -> bool:
        """检查两个域名是否对齐（用于DMARC）"""
        if not domain1 or not domain2:
            return False
        
        d1 = domain1.lower()
        d2 = domain2.lower()
        
        if d1 == d2:
            return True
        
        if d1.endswith('.' + d2):
            return True
        if d2.endswith('.' + d1):
            return True
        
        return False
    
    def _detect_suspicious_indicators(
        self, 
        basic_info: Dict, 
        received_chain: List[ReceivedHop], 
        auth_results: AuthResults,
        msg: email.message.Message
    ) -> List[SuspiciousIndicator]:
        """检测可疑指标"""
        indicators = []
        seen_keys: Set[str] = set()
        
        from_domain = basic_info.get('From_Domain', '')
        return_path_domain = basic_info.get('Return-Path_Domain', '')
        reply_to_domain = basic_info.get('Reply-To_Domain', '')
        message_id = basic_info.get('Message-ID', '')
        
        if from_domain and return_path_domain and from_domain != return_path_domain:
            if not self._is_related_domain(from_domain, return_path_domain):
                key = f"address_mismatch_return_path_{from_domain}_{return_path_domain}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="地址不一致",
                        description="发件人域与返回路径域不匹配",
                        severity="high",
                        evidence=f"From域: {from_domain}, Return-Path域: {return_path_domain}",
                        score_deduction=20,
                        unique_key=key
                    ))
        
        if from_domain and reply_to_domain and from_domain != reply_to_domain:
            if not self._is_related_domain(from_domain, reply_to_domain):
                key = f"address_mismatch_reply_to_{from_domain}_{reply_to_domain}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="地址不一致",
                        description="发件人域与回复地址域不匹配",
                        severity="medium",
                        evidence=f"From域: {from_domain}, Reply-To域: {reply_to_domain}",
                        score_deduction=15,
                        unique_key=key
                    ))
        
        if auth_results.spf:
            if auth_results.spf.status in [AuthStatus.FAIL, AuthStatus.SOFTFAIL]:
                status_type = "fail" if auth_results.spf.status == AuthStatus.FAIL else "softfail"
                key = f"spf_{status_type}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="认证失败",
                        description=f"SPF认证{auth_results.spf.status.value}",
                        severity="high" if auth_results.spf.status == AuthStatus.FAIL else "medium",
                        evidence=f"SPF状态: {auth_results.spf.status.value}, "
                               f"客户端IP: {auth_results.spf.client_ip}, "
                               f"信封发件人: {auth_results.spf.envelope_from}",
                        score_deduction=25 if auth_results.spf.status == AuthStatus.FAIL else 15,
                        unique_key=key
                    ))
        
        for dkim in auth_results.dkim:
            if dkim.status == AuthStatus.FAIL:
                key = f"dkim_fail_{dkim.domain}_{dkim.selector}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="认证失败",
                        description=f"DKIM签名验证失败 ({dkim.domain})",
                        severity="high",
                        evidence=f"DKIM域: {dkim.domain}, 选择器: {dkim.selector}, 状态: {dkim.status.value}",
                        score_deduction=25,
                        unique_key=key
                    ))
        
        if auth_results.dmarc:
            if auth_results.dmarc.status == AuthStatus.FAIL:
                policy = auth_results.dmarc.policy or "unknown"
                severity = "high" if policy in ["quarantine", "reject"] else "medium"
                deduction = 30 if policy in ["quarantine", "reject"] else 20
                
                key = f"dmarc_fail_{policy}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="认证失败",
                        description=f"DMARC认证失败 (策略: {policy})",
                        severity=severity,
                        evidence=f"DMARC域: {auth_results.dmarc.from_domain}, 策略: {policy}",
                        score_deduction=deduction,
                        unique_key=key
                    ))
        
        if not auth_results.spf and not auth_results.dkim and not auth_results.dmarc:
            if not auth_results.raw_results:
                key = "no_auth_results"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="认证缺失",
                        description="邮件缺少SPF/DKIM/DMARC认证结果",
                        severity="medium",
                        evidence="未找到Authentication-Results或Received-SPF头",
                        score_deduction=15,
                        unique_key=key
                    ))
        
        subject = basic_info.get('Subject', '')
        subject_lower = subject.lower()
        
        high_risk_found = []
        medium_risk_found = []
        low_risk_found = []
        
        for kw in self.HIGH_RISK_KEYWORDS_EN + self.HIGH_RISK_KEYWORDS_CN:
            if kw.lower() in subject_lower:
                high_risk_found.append(kw)
        
        for kw in self.MEDIUM_RISK_KEYWORDS_EN + self.MEDIUM_RISK_KEYWORDS_CN:
            if kw.lower() in subject_lower:
                medium_risk_found.append(kw)
        
        for kw in self.LOW_RISK_KEYWORDS_EN + self.LOW_RISK_KEYWORDS_CN:
            if kw.lower() in subject_lower:
                low_risk_found.append(kw)
        
        if high_risk_found:
            key = f"subject_high_risk_{'_'.join(sorted(high_risk_found[:3]))}"
            if key not in seen_keys:
                seen_keys.add(key)
                total_deduction = min(30, len(high_risk_found) * 8)
                indicators.append(SuspiciousIndicator(
                    category="内容可疑",
                    description=f"主题包含高危关键词: {', '.join(high_risk_found[:5])}",
                    severity="high",
                    evidence=f"主题: {subject}",
                    score_deduction=total_deduction,
                    unique_key=key
                ))
        elif len(medium_risk_found) >= 2:
            key = f"subject_medium_risk_{'_'.join(sorted(medium_risk_found[:3]))}"
            if key not in seen_keys:
                seen_keys.add(key)
                indicators.append(SuspiciousIndicator(
                    category="内容可疑",
                    description=f"主题包含多个中危关键词: {', '.join(medium_risk_found[:5])}",
                    severity="medium",
                    evidence=f"主题: {subject}",
                    score_deduction=min(20, len(medium_risk_found) * 5),
                    unique_key=key
                ))
        elif len(low_risk_found) >= 3:
            key = f"subject_low_risk_{'_'.join(sorted(low_risk_found[:3]))}"
            if key not in seen_keys:
                seen_keys.add(key)
                indicators.append(SuspiciousIndicator(
                    category="内容可疑",
                    description=f"主题包含多个低危关键词: {', '.join(low_risk_found[:5])}",
                    severity="low",
                    evidence=f"主题: {subject}",
                    score_deduction=min(10, len(low_risk_found) * 2),
                    unique_key=key
                ))
        
        if received_chain:
            first_hop = received_chain[0] if received_chain else None
            
            if first_hop:
                from_host = first_hop.from_host.lower()
                is_dynamic = False
                matched_patterns = []
                
                for pattern in self.DYNAMIC_IP_PATTERNS:
                    if re.search(pattern, from_host):
                        is_dynamic = True
                        matched_patterns.append(pattern)
                        break
                
                if first_hop.from_ip:
                    private_ip_patterns = [
                        r'^10\.',
                        r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
                        r'^192\.168\.',
                        r'^127\.',
                        r'^::1$',
                        r'^fc00:',
                        r'^fe80:'
                    ]
                    
                    for pattern in private_ip_patterns:
                        if re.search(pattern, first_hop.from_ip):
                            is_dynamic = True
                            matched_patterns.append("private_ip")
                            break
                
                if is_dynamic:
                    key = f"dynamic_ip_{first_hop.from_host}_{first_hop.from_ip}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        indicators.append(SuspiciousIndicator(
                            category="发送来源可疑",
                            description="邮件来自动态IP或家庭宽带连接",
                            severity="medium",
                            evidence=f"第一跳主机名: {first_hop.from_host}, IP: {first_hop.from_ip}, 类型: {first_hop.ip_type}",
                            score_deduction=12,
                            unique_key=key
                        ))
        
        if message_id and from_domain:
            mid_domain_match = re.search(r'@([a-zA-Z0-9\-\.]+)', message_id)
            if mid_domain_match:
                mid_domain = mid_domain_match.group(1).lower()
                if mid_domain != from_domain and not self._is_related_domain(from_domain, mid_domain):
                    key = f"message_id_mismatch_{mid_domain}_{from_domain}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        indicators.append(SuspiciousIndicator(
                            category="地址不一致",
                            description="Message-ID域与发件人域不匹配",
                            severity="low",
                            evidence=f"Message-ID: {message_id}, From域: {from_domain}",
                            score_deduction=5,
                            unique_key=key
                        ))
        
        if from_domain in self.KNOWN_MAIL_PROVIDERS:
            has_valid_dkim = any(
                dkim.status == AuthStatus.PASS and 
                (dkim.domain == from_domain or self._is_related_domain(from_domain, dkim.domain))
                for dkim in auth_results.dkim
            )
            
            has_valid_spf = auth_results.spf and auth_results.spf.status == AuthStatus.PASS
            
            if not has_valid_dkim and not has_valid_spf:
                key = f"provider_forgery_{from_domain}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    indicators.append(SuspiciousIndicator(
                        category="伪造检测",
                        description=f"声称来自{from_domain}但缺少有效的SPF/DKIM认证",
                        severity="high",
                        evidence=f"发件人域: {from_domain}, SPF状态: {auth_results.spf.status.value if auth_results.spf else '未找到'}, "
                               f"有效DKIM: {'是' if has_valid_dkim else '否'}",
                        score_deduction=30,
                        unique_key=key
                    ))
        
        return indicators
    
    def _is_related_domain(self, domain1: str, domain2: str) -> bool:
        """检查两个域名是否相关（同一组织的子域名）"""
        if not domain1 or not domain2:
            return True
        
        domain1 = domain1.lower()
        domain2 = domain2.lower()
        
        if domain1 == domain2:
            return True
        
        if domain1.endswith('.' + domain2) or domain2.endswith('.' + domain1):
            return True
        
        provider_aliases = {
            "gmail.com": ["googlemail.com"],
            "outlook.com": ["hotmail.com", "live.com", "msn.com"],
            "icloud.com": ["me.com", "mac.com"],
            "qq.com": ["foxmail.com"],
            "163.com": ["126.com", "yeah.net"],
            "yahoo.com": ["yahoo.co.jp", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.es", "yahoo.it"],
            "google.com": ["googleapps.com"],
            "microsoft.com": ["office365.com", "outlook365.com"]
        }
        
        for main_domain, aliases in provider_aliases.items():
            all_domains = [main_domain] + aliases
            if domain1 in all_domains and domain2 in all_domains:
                return True
        
        return False
    
    def _calculate_risk_score(self, indicators: List[SuspiciousIndicator]) -> Tuple[int, str]:
        """
        计算风险评分和风险等级
        
        优化的评分规则：
        - 同一类别的指标只扣分一次（按最高严重程度）
        - 高危词有更高权重
        """
        base_score = 100
        
        category_deductions: Dict[str, int] = {}
        category_severity: Dict[str, str] = {}
        
        severity_order = {"high": 3, "medium": 2, "low": 1}
        
        for indicator in indicators:
            cat = indicator.category
            sev_order = severity_order.get(indicator.severity, 0)
            current_sev_order = severity_order.get(category_severity.get(cat, "low"), 0)
            
            if sev_order > current_sev_order:
                category_deductions[cat] = indicator.score_deduction
                category_severity[cat] = indicator.severity
            elif sev_order == current_sev_order:
                if cat == "内容可疑" and indicator.score_deduction > category_deductions.get(cat, 0):
                    category_deductions[cat] = indicator.score_deduction
                elif indicator.score_deduction > category_deductions.get(cat, 0):
                    category_deductions[cat] = indicator.score_deduction
        
        for deduction in category_deductions.values():
            base_score -= deduction
        
        final_score = max(0, base_score)
        
        if final_score >= 80:
            risk_level = "SAFE"
        elif final_score >= 60:
            risk_level = "LOW_RISK"
        elif final_score >= 40:
            risk_level = "MEDIUM_RISK"
        elif final_score >= 20:
            risk_level = "HIGH_RISK"
        else:
            risk_level = "DANGEROUS"
        
        return final_score, risk_level


def format_analysis_result(result: AnalysisResult, output_format: str = 'text') -> str:
    """格式化分析结果输出"""
    
    if output_format == 'json':
        result_dict = {
            'basic_info': dict(result.basic_info),
            'received_chain': [
                {
                    'from_host': hop.from_host,
                    'from_ip': hop.from_ip,
                    'ip_type': hop.ip_type,
                    'by_host': hop.by_host,
                    'protocol': hop.protocol,
                    'timestamp': hop.timestamp,
                    'id': hop.id
                }
                for hop in result.received_chain
            ],
            'auth_results': {
                'spf': {
                    'status': result.auth_results.spf.status.value if result.auth_results.spf else None,
                    'client_ip': result.auth_results.spf.client_ip if result.auth_results.spf else '',
                    'envelope_from': result.auth_results.spf.envelope_from if result.auth_results.spf else '',
                    'domain': result.auth_results.spf.domain if result.auth_results.spf else '',
                    'source': result.auth_results.spf.source if result.auth_results.spf else ''
                } if result.auth_results.spf else None,
                'dkim': [
                    {
                        'status': dkim.status.value,
                        'domain': dkim.domain,
                        'selector': dkim.selector,
                        'source': dkim.source
                    }
                    for dkim in result.auth_results.dkim
                ],
                'dmarc': {
                    'status': result.auth_results.dmarc.status.value if result.auth_results.dmarc else None,
                    'from_domain': result.auth_results.dmarc.from_domain if result.auth_results.dmarc else '',
                    'policy': result.auth_results.dmarc.policy if result.auth_results.dmarc else '',
                    'source': result.auth_results.dmarc.source if result.auth_results.dmarc else ''
                } if result.auth_results.dmarc else None
            },
            'suspicious_indicators': [
                {
                    'category': ind.category,
                    'description': ind.description,
                    'severity': ind.severity,
                    'evidence': ind.evidence,
                    'score_deduction': ind.score_deduction,
                    'unique_key': ind.unique_key
                }
                for ind in result.suspicious_indicators
            ],
            'risk_score': result.risk_score,
            'risk_level': result.risk_level
        }
        return json.dumps(result_dict, ensure_ascii=False, indent=2)
    
    else:
        lines = []
        lines.append("=" * 60)
        lines.append("邮件头安全分析报告")
        lines.append("=" * 60)
        
        lines.append("\n【基本信息】")
        lines.append("-" * 40)
        for key, value in result.basic_info.items():
            if value:
                lines.append(f"{key}: {value}")
        
        lines.append("\n【Received链】")
        lines.append("-" * 40)
        for i, hop in enumerate(result.received_chain, 1):
            lines.append(f"\n第 {i} 跳:")
            lines.append(f"  来自: {hop.from_host}")
            if hop.from_ip:
                lines.append(f"  IP: {hop.from_ip} ({hop.ip_type.upper() if hop.ip_type else 'unknown'})")
            lines.append(f"  接收: {hop.by_host}")
            lines.append(f"  协议: {hop.protocol}")
            lines.append(f"  时间: {hop.timestamp}")
            if hop.id:
                lines.append(f"  ID: {hop.id}")
        
        lines.append("\n【认证结果】")
        lines.append("-" * 40)
        
        if result.auth_results.spf:
            spf = result.auth_results.spf
            status_icon = "✓" if spf.status == AuthStatus.PASS else "✗"
            source_label = " (本地配置)" if spf.source == "local_config" else ""
            lines.append(f"\nSPF: {status_icon} {spf.status.value.upper()}{source_label}")
            if spf.client_ip:
                lines.append(f"  客户端IP: {spf.client_ip}")
            if spf.envelope_from:
                lines.append(f"  信封发件人: {spf.envelope_from}")
            if spf.domain:
                lines.append(f"  域: {spf.domain}")
            if spf.reason:
                lines.append(f"  原因: {spf.reason}")
        else:
            lines.append("\nSPF: 未找到认证结果")
        
        if result.auth_results.dkim:
            for i, dkim in enumerate(result.auth_results.dkim, 1):
                status_icon = "✓" if dkim.status == AuthStatus.PASS else "✗"
                source_label = " (本地配置)" if dkim.source == "local_config" else ""
                lines.append(f"\nDKIM #{i}: {status_icon} {dkim.status.value.upper()}{source_label}")
                if dkim.domain:
                    lines.append(f"  域: {dkim.domain}")
                if dkim.selector:
                    lines.append(f"  选择器: {dkim.selector}")
                if dkim.reason:
                    lines.append(f"  原因: {dkim.reason}")
        else:
            lines.append("\nDKIM: 未找到认证结果")
        
        if result.auth_results.dmarc:
            dmarc = result.auth_results.dmarc
            status_icon = "✓" if dmarc.status == AuthStatus.PASS else "✗"
            source_label = " (本地配置)" if dmarc.source == "local_config" else ""
            lines.append(f"\nDMARC: {status_icon} {dmarc.status.value.upper()}{source_label}")
            if dmarc.from_domain:
                lines.append(f"  From域: {dmarc.from_domain}")
            if dmarc.policy:
                lines.append(f"  策略: {dmarc.policy}")
            if dmarc.reason:
                lines.append(f"  原因: {dmarc.reason}")
        else:
            lines.append("\nDMARC: 未找到认证结果")
        
        lines.append("\n【可疑指标分析】")
        lines.append("-" * 40)
        
        if result.suspicious_indicators:
            severity_order = {"high": 0, "medium": 1, "low": 2}
            sorted_indicators = sorted(
                result.suspicious_indicators,
                key=lambda x: severity_order.get(x.severity, 3)
            )
            
            for i, ind in enumerate(sorted_indicators, 1):
                severity_label = {
                    "high": "🔴 高",
                    "medium": "🟡 中",
                    "low": "🟢 低"
                }.get(ind.severity, ind.severity)
                
                lines.append(f"\n{i}. [{severity_label}] {ind.category}")
                lines.append(f"   描述: {ind.description}")
                lines.append(f"   证据: {ind.evidence}")
                lines.append(f"   扣分: -{ind.score_deduction}")
        else:
            lines.append("\n✓ 未发现明显可疑指标")
        
        lines.append("\n【风险评估】")
        lines.append("-" * 40)
        
        risk_colors = {
            "SAFE": "🟢",
            "LOW_RISK": "🟢",
            "MEDIUM_RISK": "🟡",
            "HIGH_RISK": "🟠",
            "DANGEROUS": "🔴"
        }
        
        risk_labels = {
            "SAFE": "安全",
            "LOW_RISK": "低风险",
            "MEDIUM_RISK": "中风险",
            "HIGH_RISK": "高风险",
            "DANGEROUS": "危险"
        }
        
        lines.append(f"\n风险评分: {result.risk_score}/100")
        lines.append(f"风险等级: {risk_colors.get(result.risk_level, '')} {result.risk_level} ({risk_labels.get(result.risk_level, '')})")
        
        lines.append("\n【建议】")
        lines.append("-" * 40)
        
        if result.risk_level == "SAFE":
            lines.append("\n✓ 该邮件看起来是安全的。")
        elif result.risk_level == "LOW_RISK":
            lines.append("\n⚠ 该邮件存在一些轻微可疑特征，建议谨慎对待。")
        elif result.risk_level == "MEDIUM_RISK":
            lines.append("\n⚠ 该邮件存在中等可疑特征，建议：")
            lines.append("  - 不要点击邮件中的链接")
            lines.append("  - 不要下载可疑附件")
            lines.append("  - 通过其他渠道核实发件人身份")
        elif result.risk_level == "HIGH_RISK":
            lines.append("\n⚠⚠ 该邮件存在高度可疑特征，极可能是钓鱼邮件：")
            lines.append("  - 立即删除此邮件")
            lines.append("  - 不要回复或点击任何链接")
            lines.append("  - 如已点击链接，请立即修改相关密码")
        else:
            lines.append("\n⚠⚠⚠ 该邮件非常危险，确认是钓鱼/伪造邮件：")
            lines.append("  - 立即删除此邮件")
            lines.append("  - 通知您的IT安全团队")
            lines.append("  - 检查相关账户是否有异常活动")
            lines.append("  - 启用双重身份验证(2FA)")
        
        lines.append("\n" + "=" * 60)
        
        return "\n".join(lines)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='邮件头安全分析工具 - 纯本地运行，不进行外部DNS查询',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python3 email_analyzer.py email.eml
  python3 email_analyzer.py email.eml --format json
  python3 email_analyzer.py email.eml --spf-config '{"domains": {"company.com": {"allowed_ips": ["192.168.1.0/24"], "default_action": "deny"}}}'
  python3 email_analyzer.py email.eml --dkim-config '{"domains": {"company.com": {"selectors": {"default": {"status": "valid"}}}}}'
  python3 email_analyzer.py email.eml --dmarc-config '{"domains": {"company.com": {"policy": "quarantine", "spf_align": "relaxed", "dkim_align": "relaxed"}}}'
        """
    )
    
    parser.add_argument('eml_path', help='.eml文件路径')
    parser.add_argument('--format', '-f', choices=['text', 'json'], default='text',
                        help='输出格式 (默认: text)')
    
    parser.add_argument('--spf-config', type=str, default='{}',
                        help='SPF验证配置 (JSON格式)')
    
    parser.add_argument('--dkim-config', type=str, default='{}',
                        help='DKIM验证配置 (JSON格式)')
    
    parser.add_argument('--dmarc-config', type=str, default='{}',
                        help='DMARC验证配置 (JSON格式)')
    
    args = parser.parse_args()
    
    try:
        spf_config = json.loads(args.spf_config)
    except json.JSONDecodeError:
        spf_config = {}
    
    try:
        dkim_config = json.loads(args.dkim_config)
    except json.JSONDecodeError:
        dkim_config = {}
    
    try:
        dmarc_config = json.loads(args.dmarc_config)
    except json.JSONDecodeError:
        dmarc_config = {}
    
    analyzer = EmailHeaderAnalyzer(
        spf_config=spf_config,
        dkim_config=dkim_config,
        dmarc_config=dmarc_config
    )
    
    try:
        result = analyzer.analyze(args.eml_path)
        output = format_analysis_result(result, args.format)
        print(output)
    except FileNotFoundError:
        print(f"错误: 找不到文件 {args.eml_path}")
        return 1
    except Exception as e:
        print(f"分析出错: {str(e)}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == '__main__':
    exit(main())