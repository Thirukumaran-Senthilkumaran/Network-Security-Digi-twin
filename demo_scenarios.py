HIGH_RISK_BASELINE = """access-list 100 deny tcp any host 192.168.1.30 eq 3389
access-list 100 permit udp any host 192.168.1.40 eq 53
access-list 100 deny ip any host 192.168.1.50
"""

HIGH_RISK_CHANGED = """access-list 100 permit tcp any host 192.168.1.30 eq 3389
access-list 100 permit udp any host 192.168.1.40 eq 53
access-list 100 permit ip any host 192.168.1.50
access-list 100 permit tcp any host 192.168.1.60 eq 22
"""

MEDIUM_RISK_BASELINE = """access-list 101 permit tcp 10.0.0.0/24 host 192.168.2.10 eq 8080
access-list 101 permit udp 10.0.0.0/24 host 192.168.2.20 eq 53
"""

MEDIUM_RISK_CHANGED = """access-list 101 permit tcp any host 192.168.2.10 eq 8080
access-list 101 permit udp 10.0.0.0/24 host 192.168.2.20 eq 53
"""

LOW_RISK_BASELINE = """access-list 102 permit tcp any host 192.168.3.10 eq 443
access-list 102 permit tcp any host 192.168.3.20 eq 22
"""

LOW_RISK_CHANGED = """access-list 102 permit tcp 10.0.0.0/24 host 192.168.3.10 eq 443
access-list 102 permit tcp 10.0.0.0/24 host 192.168.3.20 eq 22
"""


def load_demo_pair(level: str):
    if level == "high":
        return HIGH_RISK_BASELINE, HIGH_RISK_CHANGED
    if level == "medium":
        return MEDIUM_RISK_BASELINE, MEDIUM_RISK_CHANGED
    if level == "low":
        return LOW_RISK_BASELINE, LOW_RISK_CHANGED
    return "", ""