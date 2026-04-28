#!/usr/bin/env python3
"""
测试脚本 - 验证所有第二轮改进
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from email_analyzer import (
    EmailHeaderAnalyzer,
    SPFMechanism,
    AuthStatus,
    ReceivedHop
)


def test_ipv6_cidr():
    """测试IPv6 CIDR匹配"""
    print("\n=== 测试IPv6 CIDR匹配 ===")
    analyzer = EmailHeaderAnalyzer()
    
    test_cases = [
        ("2001:db8::1", "2001:db8::/32", True),
        ("2001:db8:1::1", "2001:db8::/32", True),
        ("2001:db9::1", "2001:db8::/32", False),
        ("fe80::1", "fe80::/10", True),
        ("fc00::1", "fc00::/7", True),
        ("2001:db8::1", "2001:db8::1/128", True),
        ("2001:db8::2", "2001:db8::1/128", False),
        ("::1", "::1/128", True),
    ]
    
    all_passed = True
    for ip, cidr, expected in test_cases:
        result = analyzer._ip_in_cidr(ip, cidr)
        status = "✓" if result == expected else "✗"
        if result != expected:
            all_passed = False
        print(f"  {status} {ip} in {cidr} -> {result} (expected: {expected})")
    
    return all_passed


def test_private_ip_detection():
    """测试私有IP检测"""
    print("\n=== 测试私有IP检测 ===")
    analyzer = EmailHeaderAnalyzer()
    
    test_cases = [
        ("10.0.0.1", True),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("172.32.0.1", False),
        ("192.168.1.1", True),
        ("127.0.0.1", True),
        ("169.254.1.1", True),
        ("8.8.8.8", False),
        ("203.0.113.45", False),
        ("::1", True),
        ("fc00::1", True),
        ("fe80::1", True),
        ("2001:db8::1", False),
    ]
    
    all_passed = True
    for ip, expected in test_cases:
        result = analyzer._is_private_ip(ip)
        status = "✓" if result == expected else "✗"
        if result != expected:
            all_passed = False
        print(f"  {status} {ip} is private -> {result} (expected: {expected})")
    
    return all_passed


def test_get_client_ip():
    """测试获取第一个非私有IP"""
    print("\n=== 测试获取客户端IP ===")
    analyzer = EmailHeaderAnalyzer()
    
    received_chain = [
        ReceivedHop(
            raw_header="Received: from dynamic-192-0-2-100.isp.com ...",
            from_host="dynamic-192-0-2-100.isp.com",
            from_ip="192.0.2.100",
            ip_type="ipv4",
            is_private_ip=False,
            by_host="mx.example.com",
            protocol="ESMTP",
            timestamp="Mon, 28 Apr 2025 11:00:00 +0800"
        ),
        ReceivedHop(
            raw_header="Received: from mx.example.com (localhost [127.0.0.1]) ...",
            from_host="mx.example.com",
            from_ip="127.0.0.1",
            ip_type="ipv4",
            is_private_ip=True,
            by_host="mx.example.com",
            protocol="ESMTP",
            timestamp="Mon, 28 Apr 2025 11:00:00 +0800"
        ),
    ]
    
    client_ip = analyzer._get_client_ip(received_chain)
    print(f"  Received链IP: [192.0.2.100 (公网), 127.0.0.1 (私有)]")
    print(f"  获取的客户端IP: {client_ip}")
    print(f"  预期: 192.0.2.100 (第一个非私有IP)")
    
    return client_ip == "192.0.2.100"


def test_spf_mechanism_parsing():
    """测试SPF机制解析"""
    print("\n=== 测试SPF机制解析 ===")
    analyzer = EmailHeaderAnalyzer()
    
    test_cases = [
        (
            "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:example.com mx include:spf.example.com -all",
            [
                ("ip4", "192.0.2.0", "+", 24),
                ("ip6", "2001:db8::", "+", 32),
                ("a", "example.com", "+", None),
                ("mx", "", "+", None),
                ("include", "spf.example.com", "+", None),
                ("all", "", "-", None),
            ]
        ),
        (
            "v=spf1 ~all",
            [("all", "", "~", None)]
        ),
        (
            "v=spf1 +ip4:8.8.8.8 ?all",
            [("ip4", "8.8.8.8", "+", None), ("all", "", "?", None)]
        ),
    ]
    
    all_passed = True
    for spf_record, expected in test_cases:
        mechanisms = analyzer._parse_spf_mechanisms(spf_record)
        print(f"\n  解析: {spf_record}")
        for i, (mech, exp) in enumerate(zip(mechanisms, expected)):
            mech_type, value, qualifier, prefix_len = exp
            match = (
                mech.mechanism_type == mech_type and
                mech.value == value and
                mech.qualifier == qualifier and
                mech.prefix_len == prefix_len
            )
            status = "✓" if match else "✗"
            if not match:
                all_passed = False
            print(f"    {status} 机制{i+1}: type={mech.mechanism_type}, value={mech.value}, qualifier={mech.qualifier}, prefix_len={mech.prefix_len}")
    
    return all_passed


def test_dynamic_ip_detection():
    """测试动态IP检测正则收紧"""
    print("\n=== 测试动态IP检测正则收紧 ===")
    import re
    
    analyzer = EmailHeaderAnalyzer()
    patterns = analyzer.DYNAMIC_IP_PATTERNS
    
    def is_dynamic(host):
        host_lower = host.lower()
        for pattern in patterns:
            if re.search(pattern, host_lower):
                return True
        return False
    
    should_match = [
        "192-0-2-100.dynamic.isp.com",
        "192.0.2.100.dhcp.isp.com",
        "cpe-192-0-2-100.isp.com",
        "pool-192-0-2-100.isp.com",
        "dynamic-192-0-2-100.some-isp.com",
        "ppp-192-0-2-100.isp.net",
        "pppoe-10-0-0-1.isp.net",
        "10-0-0-1.customer.isp.com",
        "112-80-123-45.dynamic.hz.163.com",
        "112-80-123-45.dhcp.gd.163.com",
    ]
    
    should_not_match = [
        "mail.google.com",
        "smtp.outlook.com",
        "mx1.example.com",
        "server1.dynamic.com",
        "dynamic-server.example.com",
        "pool.example.com",
        "dhcp.example.com",
        "cpe.example.com",
        "node.example.com",
    ]
    
    all_passed = True
    print("\n  应该匹配动态IP的域名:")
    for host in should_match:
        result = is_dynamic(host)
        status = "✓" if result else "✗"
        if not result:
            all_passed = False
        print(f"    {status} {host} -> {result}")
    
    print("\n  不应该匹配动态IP的域名:")
    for host in should_not_match:
        result = is_dynamic(host)
        status = "✓" if not result else "✗"
        if result:
            all_passed = False
        print(f"    {status} {host} -> {result}")
    
    return all_passed


def test_known_mail_providers():
    """测试已知邮件服务商列表是否只保留纯邮箱域名"""
    print("\n=== 测试已知邮件服务商列表 ===")
    analyzer = EmailHeaderAnalyzer()
    
    business_domains = [
        "google.com", "microsoft.com", "office365.com",
        "paypal.com", "amazon.com", "ebay.com",
        "facebook.com", "twitter.com", "linkedin.com",
        "instagram.com", "whatsapp.com", "telegram.org",
        "discord.com", "slack.com", "zoom.us",
        "dropbox.com", "box.com",
    ]
    
    pure_email_domains = [
        "gmail.com", "outlook.com", "hotmail.com",
        "yahoo.com", "protonmail.com", "icloud.com",
        "qq.com", "163.com", "126.com",
        "sina.com", "sohu.com", "foxmail.com",
    ]
    
    all_passed = True
    print("  检查商务类域名是否已删除:")
    for domain in business_domains:
        if domain in analyzer.KNOWN_MAIL_PROVIDERS:
            print(f"    ✗ {domain} 仍在列表中 (应该已删除)")
            all_passed = False
        else:
            print(f"    ✓ {domain} 已正确删除")
    
    print("\n  检查纯邮箱域名是否保留:")
    for domain in pure_email_domains:
        if domain in analyzer.KNOWN_MAIL_PROVIDERS:
            print(f"    ✓ {domain} 已正确保留")
        else:
            print(f"    ✗ {domain} 不在列表中 (应该保留)")
            all_passed = False
    
    return all_passed


def run_all_tests():
    """运行所有测试"""
    print("=" * 60)
    print("第二轮改进功能测试")
    print("=" * 60)
    
    results = {}
    
    results["IPv6 CIDR匹配"] = test_ipv6_cidr()
    results["私有IP检测"] = test_private_ip_detection()
    results["获取客户端IP"] = test_get_client_ip()
    results["SPF机制解析"] = test_spf_mechanism_parsing()
    results["动态IP检测"] = test_dynamic_ip_detection()
    results["邮件服务商列表"] = test_known_mail_providers()
    
    print("\n" + "=" * 60)
    print("测试结果汇总")
    print("=" * 60)
    
    all_passed = True
    for test_name, passed in results.items():
        status = "✓ 通过" if passed else "✗ 失败"
        if not passed:
            all_passed = False
        print(f"  {status}: {test_name}")
    
    print("\n" + "=" * 60)
    if all_passed:
        print("✅ 所有测试通过!")
    else:
        print("❌ 部分测试失败，请检查代码")
    print("=" * 60)
    
    return all_passed


if __name__ == "__main__":
    run_all_tests()
