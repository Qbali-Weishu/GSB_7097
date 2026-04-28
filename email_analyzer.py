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
from typing import Dict, List, Any, Optional, Tuple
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


@dataclass
class DKIMResult:
    """DKIM认证结果"""
    status: AuthStatus
    reason: str = ""
    domain: str = ""
    selector: str = ""


@dataclass
class DMARCResult:
    """DMARC认证结果"""
    status: AuthStatus
    reason: str = ""
    from_domain: str = ""
    policy: str = ""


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


@dataclass
class AnalysisResult:
    """分析结果"""
    basic_info: Dict[str, Any] = field(default_factory=dict)
    received_chain: List[ReceivedHop] = field(default_factory=list)
    auth_results: AuthResults = field(default_factory=AuthResults)
    suspicious_indicators: List[SuspiciousIndicator] = field(default_factory=list)
    risk_score: int = 100  # 100分表示最安全，0表示最危险
    risk_level: str = "UNKNOWN"


class EmailHeaderAnalyzer:
    """邮件头安全分析器"""
    
    # 已知的邮件服务提供商域名（用于识别伪造）
    KNOWN_MAIL_PROVIDERS = [
        "gmail.com", "googlemail.com",
        "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "yahoo.co.jp",
        "icloud.com", "me.com", "mac.com",
        "qq.com", "foxmail.com",
        "163.com", "126.com", "yeah.net",
        "sina.com", "sina.cn",
        "sohu.com",
        "139.com",
        "aliyun.com"
    ]
    
    # 可疑关键词（常用于钓鱼邮件）
    SUSPICIOUS_KEYWORDS = [
        "verify", "verification", "confirm", "confirmation",
        "urgent", "immediately", "action required", "alert",
        "suspend", "suspension", "limited", "account",
        "password", "login", "security", "update",
        "verify your", "click here", "login now",
        "您的账户", "验证", "确认", "紧急", "立即",
        "账户异常", "密码", "登录", "安全", "更新"
    ]
    
    def __init__(self, spf_config: Dict = None, dkim_config: Dict = None, dmarc_config: Dict = None):
        """
        初始化分析器
        
        Args:
            spf_config: SPF验证配置（用于本地模拟验证，不进行DNS查询）
            dkim_config: DKIM验证配置
            dmarc_config: DMARC验证配置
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
        # 解析邮件
        with open(eml_path, 'rb') as f:
            msg = email.message_from_binary_file(f, policy=email.policy.default)
        
        result = AnalysisResult()
        
        # 1. 提取基本信息
        result.basic_info = self._extract_basic_info(msg)
        
        # 2. 分析Received链
        result.received_chain = self._analyze_received_chain(msg)
        
        # 3. 分析认证结果
        result.auth_results = self._analyze_auth_results(msg)
        
        # 4. 检测可疑指标
        result.suspicious_indicators = self._detect_suspicious_indicators(
            result.basic_info, 
            result.received_chain, 
            result.auth_results,
            msg
        )
        
        # 5. 计算风险评分
        result.risk_score, result.risk_level = self._calculate_risk_score(result.suspicious_indicators)
        
        return result
    
    def _extract_basic_info(self, msg: email.message.Message) -> Dict[str, Any]:
        """提取基本邮件信息"""
        info = OrderedDict()
        
        # Subject
        subject = msg.get('Subject', '')
        if isinstance(subject, str):
            info['Subject'] = subject
        else:
            info['Subject'] = str(subject) if subject else ""
        
        # From
        from_header = msg.get('From', '')
        info['From'] = str(from_header) if from_header else ""
        info['From_Domain'] = self._extract_domain_from_address(info['From'])
        
        # Reply-To
        reply_to = msg.get('Reply-To', '')
        info['Reply-To'] = str(reply_to) if reply_to else ""
        info['Reply-To_Domain'] = self._extract_domain_from_address(info['Reply-To'])
        
        # To
        to_header = msg.get('To', '')
        info['To'] = str(to_header) if to_header else ""
        
        # Date
        date = msg.get('Date', '')
        info['Date'] = str(date) if date else ""
        
        # Message-ID
        message_id = msg.get('Message-ID', '')
        info['Message-ID'] = str(message_id) if message_id else ""
        
        # Return-Path
        return_path = msg.get('Return-Path', '')
        info['Return-Path'] = str(return_path) if return_path else ""
        info['Return-Path_Domain'] = self._extract_domain_from_address(info['Return-Path'])
        
        # X-Mailer
        x_mailer = msg.get('X-Mailer', '')
        info['X-Mailer'] = str(x_mailer) if x_mailer else ""
        
        return info
    
    def _extract_domain_from_address(self, address: str) -> str:
        """从邮件地址中提取域名"""
        if not address:
            return ""
        
        # 匹配类似 <user@domain.com> 或 user@domain.com 的格式
        match = re.search(r'@([a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z]{2,})', address)
        if match:
            return match.group(1).lower()
        return ""
    
    def _analyze_received_chain(self, msg: email.message.Message) -> List[ReceivedHop]:
        """分析Received链"""
        received_headers = msg.get_all('Received', [])
        hops = []
        
        # Received头是按接收顺序添加的，最新的在前
        # 我们按时间顺序处理（从最早到最新）
        for header in reversed(received_headers):
            hop = ReceivedHop(raw_header=header)
            
            # 解析 from 部分
            from_match = re.search(r'from\s+([^\s;]+)', header, re.IGNORECASE)
            if from_match:
                hop.from_host = from_match.group(1)
            
            # 解析 IP 地址 (from 后面的 [192.168.1.1] 格式)
            ip_match = re.search(r'from\s+[^\s]+\s+\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]', header)
            if ip_match:
                hop.from_ip = ip_match.group(1)
            
            # 解析 by 部分
            by_match = re.search(r'by\s+([^\s;]+)', header, re.IGNORECASE)
            if by_match:
                hop.by_host = by_match.group(1)
            
            # 解析 protocol (with 后面)
            proto_match = re.search(r'with\s+([A-Za-z0-9]+)', header)
            if proto_match:
                hop.protocol = proto_match.group(1)
            
            # 解析 id
            id_match = re.search(r'id\s+([^\s;]+)', header, re.IGNORECASE)
            if id_match:
                hop.id = id_match.group(1)
            
            # 解析时间戳 (分号后面的部分)
            timestamp_match = re.search(r';\s*(.*?)\s*$', header)
            if timestamp_match:
                hop.timestamp = timestamp_match.group(1).strip()
            
            hops.append(hop)
        
        return hops
    
    def _analyze_auth_results(self, msg: email.message.Message) -> AuthResults:
        """分析认证结果（SPF、DKIM、DMARC）"""
        results = AuthResults()
        
        # 获取所有 Authentication-Results 头
        auth_headers = msg.get_all('Authentication-Results', [])
        results.raw_results = [str(h) for h in auth_headers]
        
        for header in auth_headers:
            header_str = str(header).lower()
            
            # 解析 SPF 结果
            spf_match = re.search(r'spf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)', header_str)
            if spf_match:
                status_str = spf_match.group(1)
                status = AuthStatus(status_str)
                
                # 提取更多信息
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
                    domain=domain
                )
            
            # 解析 DKIM 结果
            # DKIM 可能有多个结果
            dkim_matches = re.finditer(r'dkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)', header_str)
            for dkim_match in dkim_matches:
                status_str = dkim_match.group(1)
                status = AuthStatus(status_str)
                
                # 提取 domain 和 selector
                domain = ""
                selector = ""
                
                # 查找 dkim 的上下文
                # 通常格式：dkim=pass header.d=example.com header.s=selector1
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
                    selector=selector
                ))
            
            # 解析 DMARC 结果
            dmarc_match = re.search(r'dmarc\s*=\s*(pass|fail|none)', header_str)
            if dmarc_match:
                status_str = dmarc_match.group(1)
                status = AuthStatus(status_str)
                
                # 提取更多信息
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
                    policy=policy
                )
        
        # 如果没有 Authentication-Results 头，尝试从 Received-SPF 头获取
        received_spf = msg.get('Received-SPF', '')
        if received_spf and not results.spf:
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
                reason=str(received_spf)
            )
        
        return results
    
    def _detect_suspicious_indicators(
        self, 
        basic_info: Dict, 
        received_chain: List[ReceivedHop], 
        auth_results: AuthResults,
        msg: email.message.Message
    ) -> List[SuspiciousIndicator]:
        """检测可疑指标"""
        indicators = []
        
        # 1. 检查 From 与 Return-Path 域不匹配
        from_domain = basic_info.get('From_Domain', '')
        return_path_domain = basic_info.get('Return-Path_Domain', '')
        
        if from_domain and return_path_domain and from_domain != return_path_domain:
            # 检查是否是已知邮件提供商的子域名情况
            if not self._is_related_domain(from_domain, return_path_domain):
                indicators.append(SuspiciousIndicator(
                    category="地址不一致",
                    description="发件人域与返回路径域不匹配",
                    severity="high",
                    evidence=f"From域: {from_domain}, Return-Path域: {return_path_domain}",
                    score_deduction=20
                ))
        
        # 2. 检查 From 与 Reply-To 域不匹配
        reply_to_domain = basic_info.get('Reply-To_Domain', '')
        if from_domain and reply_to_domain and from_domain != reply_to_domain:
            if not self._is_related_domain(from_domain, reply_to_domain):
                indicators.append(SuspiciousIndicator(
                    category="地址不一致",
                    description="发件人域与回复地址域不匹配",
                    severity="medium",
                    evidence=f"From域: {from_domain}, Reply-To域: {reply_to_domain}",
                    score_deduction=15
                ))
        
        # 3. 检查 SPF 认证失败
        if auth_results.spf:
            if auth_results.spf.status in [AuthStatus.FAIL, AuthStatus.SOFTFAIL]:
                indicators.append(SuspiciousIndicator(
                    category="认证失败",
                    description=f"SPF认证{auth_results.spf.status.value}",
                    severity="high" if auth_results.spf.status == AuthStatus.FAIL else "medium",
                    evidence=f"SPF状态: {auth_results.spf.status.value}, "
                           f"客户端IP: {auth_results.spf.client_ip}, "
                           f"信封发件人: {auth_results.spf.envelope_from}",
                    score_deduction=25 if auth_results.spf.status == AuthStatus.FAIL else 15
                ))
        
        # 4. 检查 DKIM 认证失败
        for dkim in auth_results.dkim:
            if dkim.status == AuthStatus.FAIL:
                indicators.append(SuspiciousIndicator(
                    category="认证失败",
                    description="DKIM签名验证失败",
                    severity="high",
                    evidence=f"DKIM域: {dkim.domain}, 选择器: {dkim.selector}, 状态: {dkim.status.value}",
                    score_deduction=25
                ))
        
        # 5. 检查 DMARC 认证失败
        if auth_results.dmarc:
            if auth_results.dmarc.status == AuthStatus.FAIL:
                policy = auth_results.dmarc.policy or "unknown"
                severity = "high" if policy in ["quarantine", "reject"] else "medium"
                deduction = 30 if policy in ["quarantine", "reject"] else 20
                
                indicators.append(SuspiciousIndicator(
                    category="认证失败",
                    description=f"DMARC认证失败 (策略: {policy})",
                    severity=severity,
                    evidence=f"DMARC域: {auth_results.dmarc.from_domain}, 策略: {policy}",
                    score_deduction=deduction
                ))
        
        # 6. 检查缺少认证结果
        if not auth_results.spf and not auth_results.dkim and not auth_results.dmarc:
            if not auth_results.raw_results:
                indicators.append(SuspiciousIndicator(
                    category="认证缺失",
                    description="邮件缺少SPF/DKIM/DMARC认证结果",
                    severity="medium",
                    evidence="未找到Authentication-Results或Received-SPF头",
                    score_deduction=15
                ))
        
        # 7. 检查 Subject 中的可疑关键词
        subject = basic_info.get('Subject', '').lower()
        found_keywords = []
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword.lower() in subject:
                found_keywords.append(keyword)
        
        if len(found_keywords) >= 2:
            indicators.append(SuspiciousIndicator(
                category="内容可疑",
                description=f"主题包含多个可疑关键词: {', '.join(found_keywords)}",
                severity="medium",
                evidence=f"主题: {basic_info.get('Subject', '')}",
                score_deduction=10
            ))
        
        # 8. 检查 Received 链中的可疑情况
        if received_chain:
            # 检查第一跳（发送方）的主机名
            first_hop = received_chain[0] if received_chain else None
            
            if first_hop:
                # 检查是否是动态IP或家庭宽带IP（通过反向DNS模式判断）
                # 常见模式: 192-168-1-1.dynamic.example.com
                from_host = first_hop.from_host.lower()
                dynamic_patterns = [
                    r'dynamic', r'dhcp', r'ppp', r'dialup', r'pool',
                    r'cpe-', r'client-', r'user-', r'broadband'
                ]
                
                for pattern in dynamic_patterns:
                    if re.search(pattern, from_host):
                        indicators.append(SuspiciousIndicator(
                            category="发送来源可疑",
                            description="邮件来自动态IP或家庭宽带连接",
                            severity="medium",
                            evidence=f"第一跳主机名: {first_hop.from_host}, IP: {first_hop.from_ip}",
                            score_deduction=12
                        ))
                        break
        
        # 9. 检查 Message-ID 域与 From 域不匹配
        message_id = basic_info.get('Message-ID', '')
        if message_id and from_domain:
            mid_domain_match = re.search(r'@([a-zA-Z0-9\-\.]+)', message_id)
            if mid_domain_match:
                mid_domain = mid_domain_match.group(1).lower()
                if mid_domain != from_domain and not self._is_related_domain(from_domain, mid_domain):
                    indicators.append(SuspiciousIndicator(
                        category="地址不一致",
                        description="Message-ID域与发件人域不匹配",
                        severity="low",
                        evidence=f"Message-ID: {message_id}, From域: {from_domain}",
                        score_deduction=5
                    ))
        
        # 10. 检查已知邮件提供商的伪造情况
        if from_domain in self.KNOWN_MAIL_PROVIDERS:
            # 如果是已知邮件提供商，检查是否有有效的DKIM签名
            has_valid_dkim = any(
                dkim.status == AuthStatus.PASS and 
                (dkim.domain == from_domain or self._is_related_domain(from_domain, dkim.domain))
                for dkim in auth_results.dkim
            )
            
            has_valid_spf = auth_results.spf and auth_results.spf.status == AuthStatus.PASS
            
            if not has_valid_dkim and not has_valid_spf:
                indicators.append(SuspiciousIndicator(
                    category="伪造检测",
                    description=f"声称来自{from_domain}但缺少有效的SPF/DKIM认证",
                    severity="high",
                    evidence=f"发件人域: {from_domain}, SPF状态: {auth_results.spf.status.value if auth_results.spf else '未找到'}, "
                           f"有效DKIM: {'是' if has_valid_dkim else '否'}",
                    score_deduction=30
                ))
        
        return indicators
    
    def _is_related_domain(self, domain1: str, domain2: str) -> bool:
        """检查两个域名是否相关（同一组织的子域名）"""
        if not domain1 or not domain2:
            return True  # 如果有一个为空，认为是相关的
        
        domain1 = domain1.lower()
        domain2 = domain2.lower()
        
        # 完全相同
        if domain1 == domain2:
            return True
        
        # 检查是否是子域名关系
        if domain1.endswith('.' + domain2) or domain2.endswith('.' + domain1):
            return True
        
        # 特殊情况：已知邮件提供商的别名
        provider_aliases = {
            "gmail.com": ["googlemail.com"],
            "outlook.com": ["hotmail.com", "live.com", "msn.com"],
            "icloud.com": ["me.com", "mac.com"],
            "qq.com": ["foxmail.com"],
            "163.com": ["126.com", "yeah.net"]
        }
        
        for main_domain, aliases in provider_aliases.items():
            all_domains = [main_domain] + aliases
            if domain1 in all_domains and domain2 in all_domains:
                return True
        
        return False
    
    def _calculate_risk_score(self, indicators: List[SuspiciousIndicator]) -> Tuple[int, str]:
        """
        计算风险评分和风险等级
        
        评分规则：
        - 基础分：100分（最安全）
        - 每个可疑指标扣除相应分数
        - 风险等级：
          * 80-100: 安全 (SAFE)
          * 60-79: 低风险 (LOW_RISK)
          * 40-59: 中风险 (MEDIUM_RISK)
          * 20-39: 高风险 (HIGH_RISK)
          * 0-19: 危险 (DANGEROUS)
        """
        base_score = 100
        
        for indicator in indicators:
            base_score -= indicator.score_deduction
        
        # 确保分数不低于0
        final_score = max(0, base_score)
        
        # 确定风险等级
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
        # 转换为可序列化的字典
        result_dict = {
            'basic_info': dict(result.basic_info),
            'received_chain': [
                {
                    'from_host': hop.from_host,
                    'from_ip': hop.from_ip,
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
                    'domain': result.auth_results.spf.domain if result.auth_results.spf else ''
                } if result.auth_results.spf else None,
                'dkim': [
                    {
                        'status': dkim.status.value,
                        'domain': dkim.domain,
                        'selector': dkim.selector
                    }
                    for dkim in result.auth_results.dkim
                ],
                'dmarc': {
                    'status': result.auth_results.dmarc.status.value if result.auth_results.dmarc else None,
                    'from_domain': result.auth_results.dmarc.from_domain if result.auth_results.dmarc else '',
                    'policy': result.auth_results.dmarc.policy if result.auth_results.dmarc else ''
                } if result.auth_results.dmarc else None
            },
            'suspicious_indicators': [
                {
                    'category': ind.category,
                    'description': ind.description,
                    'severity': ind.severity,
                    'evidence': ind.evidence,
                    'score_deduction': ind.score_deduction
                }
                for ind in result.suspicious_indicators
            ],
            'risk_score': result.risk_score,
            'risk_level': result.risk_level
        }
        return json.dumps(result_dict, ensure_ascii=False, indent=2)
    
    else:  # text format
        lines = []
        lines.append("=" * 60)
        lines.append("邮件头安全分析报告")
        lines.append("=" * 60)
        
        # 基本信息
        lines.append("\n【基本信息】")
        lines.append("-" * 40)
        for key, value in result.basic_info.items():
            if value:
                lines.append(f"{key}: {value}")
        
        # Received链
        lines.append("\n【Received链】")
        lines.append("-" * 40)
        for i, hop in enumerate(result.received_chain, 1):
            lines.append(f"\n第 {i} 跳:")
            lines.append(f"  来自: {hop.from_host} ({hop.from_ip})")
            lines.append(f"  接收: {hop.by_host}")
            lines.append(f"  协议: {hop.protocol}")
            lines.append(f"  时间: {hop.timestamp}")
            if hop.id:
                lines.append(f"  ID: {hop.id}")
        
        # 认证结果
        lines.append("\n【认证结果】")
        lines.append("-" * 40)
        
        if result.auth_results.spf:
            spf = result.auth_results.spf
            status_icon = "✓" if spf.status == AuthStatus.PASS else "✗"
            lines.append(f"\nSPF: {status_icon} {spf.status.value.upper()}")
            if spf.client_ip:
                lines.append(f"  客户端IP: {spf.client_ip}")
            if spf.envelope_from:
                lines.append(f"  信封发件人: {spf.envelope_from}")
            if spf.domain:
                lines.append(f"  域: {spf.domain}")
        else:
            lines.append("\nSPF: 未找到认证结果")
        
        if result.auth_results.dkim:
            for i, dkim in enumerate(result.auth_results.dkim, 1):
                status_icon = "✓" if dkim.status == AuthStatus.PASS else "✗"
                lines.append(f"\nDKIM #{i}: {status_icon} {dkim.status.value.upper()}")
                if dkim.domain:
                    lines.append(f"  域: {dkim.domain}")
                if dkim.selector:
                    lines.append(f"  选择器: {dkim.selector}")
        else:
            lines.append("\nDKIM: 未找到认证结果")
        
        if result.auth_results.dmarc:
            dmarc = result.auth_results.dmarc
            status_icon = "✓" if dmarc.status == AuthStatus.PASS else "✗"
            lines.append(f"\nDMARC: {status_icon} {dmarc.status.value.upper()}")
            if dmarc.from_domain:
                lines.append(f"  From域: {dmarc.from_domain}")
            if dmarc.policy:
                lines.append(f"  策略: {dmarc.policy}")
        else:
            lines.append("\nDMARC: 未找到认证结果")
        
        # 可疑指标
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
        
        # 风险评分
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
        
        # 建议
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
        else:  # DANGEROUS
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
  python email_analyzer.py email.eml
  python email_analyzer.py email.eml --format json
  python email_analyzer.py email.eml --spf-config '{"allowed_ips": ["192.168.1.1"]}'
        """
    )
    
    parser.add_argument('eml_path', help='.eml文件路径')
    parser.add_argument('--format', '-f', choices=['text', 'json'], default='text',
                        help='输出格式 (默认: text)')
    
    # SPF 配置
    parser.add_argument('--spf-config', type=str, default='{}',
                        help='SPF验证配置 (JSON格式，如: {"allowed_ips": ["192.168.1.1"]})')
    
    # DKIM 配置
    parser.add_argument('--dkim-config', type=str, default='{}',
                        help='DKIM验证配置 (JSON格式)')
    
    # DMARC 配置
    parser.add_argument('--dmarc-config', type=str, default='{}',
                        help='DMARC验证配置 (JSON格式)')
    
    args = parser.parse_args()
    
    # 解析配置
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
    
    # 创建分析器并分析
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