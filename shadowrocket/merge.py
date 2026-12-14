# -*- coding: utf-8 -*-
"""把 sr_ad_only.conf 的 Reject 规则并入 lazy_group.conf 的 [Rule] 顶部。"""
import re
import io

BASE = "lazy_group.conf"
ADS = "sr_ad_only.conf"
OUT = "lazy_group_banad.conf"

with io.open(BASE, encoding="utf-8") as f:
    base_lines = f.read().splitlines()

with io.open(ADS, encoding="utf-8") as f:
    ad_lines = f.read().splitlines()

# 1. 抽取 Reject 规则
rule_re = re.compile(r"^(DOMAIN-SUFFIX|DOMAIN|DOMAIN-KEYWORD|DOMAIN-WILDCARD|IP-CIDR|IP-CIDR6|USER-AGENT|URL-REGEX),")
seen = set()
domain_rules = []
ip_rules = []
for ln in ad_lines:
    s = ln.strip()
    if not s or s.startswith("#"):
        continue
    if not rule_re.match(s):
        continue
    parts = [p.strip() for p in s.split(",")]
    if len(parts) < 3 or parts[-1].lower() != "reject":
        continue
    rtype, value = parts[0], parts[1].lower()
    key = (rtype, value)
    if key in seen:
        continue
    seen.add(key)
    if rtype in ("IP-CIDR", "IP-CIDR6"):
        ip_rules.append("%s,%s,REJECT,no-resolve" % (rtype, parts[1]))
    else:
        domain_rules.append("%s,%s,REJECT" % (rtype, parts[1]))

# 2. 找出基准配置里已有的域名，避免重复定义
existing = set()
for ln in base_lines:
    s = ln.strip()
    if rule_re.match(s):
        p = [x.strip() for x in s.split(",")]
        if len(p) >= 2:
            existing.add(p[1].lower())

before = len(domain_rules)
domain_rules = [r for r in domain_rules if r.split(",")[1] not in existing]
collisions = before - len(domain_rules)

domain_rules.sort()
ip_rules.sort()

# 3. 定位插入点：第一条 RULE-SET 之前
insert_at = None
for i, ln in enumerate(base_lines):
    if ln.startswith("RULE-SET,"):
        insert_at = i
        break
if insert_at is None:
    raise SystemExit("未找到 RULE-SET 插入点")

block = []
block.append("# " + "=" * 72)
block.append("# 广告/垃圾域名拦截（来自 Johnshall/Shadowrocket-ADBlock-Rules-Forever 的 sr_ad_only.conf）")
block.append("# 构建时间 UTC 2026-12-13 23:02:51 ｜ 规则数 %d（域名 %d + IP %d）" %
             (len(domain_rules) + len(ip_rules), len(domain_rules), len(ip_rules)))
block.append("# 注意：本段必须位于所有 RULE-SET 与 GEOIP 之前，否则会被直连规则抢先命中而失效。")
block.append("# IP-CIDR 已统一追加 no-resolve，避免为未命中域名触发额外的本地 DNS 解析。")
block.append("# " + "=" * 72)
block.extend(domain_rules)
block.append("")
block.extend(ip_rules)
block.append("# " + "=" * 72)
block.append("")

out_lines = base_lines[:insert_at] + block + base_lines[insert_at:]

with io.open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out_lines) + "\n")

print("域名规则: %d" % len(domain_rules))
print("IP规则  : %d" % len(ip_rules))
print("与基准冲突被丢弃: %d" % collisions)
print("总规则  : %d" % (len(domain_rules) + len(ip_rules)))
