#!/usr/bin/env python3
# 用日志中心的真实日志跑一遍 Sigma 规则（一个极简评估器）
#
# 为什么写这个：Sigma 规则只做 YAML 校验说明"格式对"，不说明"逻辑会在本环境命中"。
# 这个脚本把 7 条规则套到 central.log 上，看它们到底抓不抓得到东西。
# 它只支持本项目规则用到的子集：field / field|re / field|contains、
# selection / selection and not filter / count() by field > N。
# 不代替真实 SIEM：字段映射、后端语法仍要按目标平台调整。

import glob
import re
import subprocess
import sys

import yaml


def raw_log():
    r = subprocess.run(["docker", "exec", "lab-log", "cat", "/var/log/central.log"],
                       capture_output=True, text=True)
    return r.stdout


ACCESS = re.compile(r'\b(web|files|app)\[\d+\]:? (\S+) \S+ \S+ \[([^\]]+)\] "(\w+) ([^"]*?) (?:HTTP/[\d.]+)?" (\d+) (\S+)')
AUDIT = re.compile(r'dbaudit\[\d+\]:? db-audit time=(\S+ \S+) thread=(\d+) cmd=(\S+) user=(.*?) sql=(.*)$')


def parse(raw):
    web, mysql = [], []
    for line in raw.splitlines():
        m = ACCESS.search(line)
        if m:
            kind, ip, ts, method, uri, status, size = m.groups()
            stem, _, query = uri.partition('?')
            web.append({
                'time': ts, 'src_ip': ip, 'cs-method': method, 'uri': uri,
                'cs-uri-stem': stem, 'cs-uri-query': query,
                'sc-status': status, 'source': kind,
            })
            continue
        m = AUDIT.search(line)
        if m:
            ts, thread, cmd, user, sql = m.groups()
            mysql.append({
                'time': ts, 'thread_id': thread, 'command_type': cmd,
                'user_host': user.strip(), 'argument': sql, 'event_time': ts,
            })
    return web, mysql


def match(selection, fields):
    for key, val in selection.items():
        field, _, op = key.partition('|')
        op = op or 'equals'
        actual = fields.get(field, '')
        if op == 're':
            if not re.search(val, actual, re.I):
                return False
        elif op == 'contains':
            vals = val if isinstance(val, list) else [val]
            if not any(str(v).lower() in actual.lower() for v in vals):
                return False
        else:
            wanted = [str(v) for v in val] if isinstance(val, list) else [str(val)]
            if actual not in wanted:
                return False
    return True


def evaluate(rule, events):
    det = rule['detection']
    cond = det['condition']

    agg = re.match(r'\s*(\w+)\s*\|\s*count\(\)\s*by\s+(\w+)\s*>\s*(\d+)', cond)
    if agg:
        sel_name, field, threshold = agg.group(1), agg.group(2), int(agg.group(3))
        counter = {}
        for ev in events:
            if match(det[sel_name], ev):
                counter[ev.get(field, '')] = counter.get(ev.get(field, ''), 0) + 1
        hits = [k for k, v in counter.items() if v > threshold]
        return hits, f"按 {field} 聚合，超过 {threshold} 次的有：{', '.join(hits) or '无'}"

    names = re.findall(r'\b(\w+)\b', cond)
    negatives = re.findall(r'not\s+(\w+)', cond)
    # 关键：被 "not" 排除的选择项不能算进必须匹配的条件里
    positives = [n for n in names if n in det and n not in negatives and n != 'not']
    hits = []
    for ev in events:
        if all(match(det[n], ev) for n in positives) and not any(n in det and match(det[n], ev) for n in negatives):
            hits.append(ev)
    return hits, ""


def main():
    web, mysql = parse(raw_log())
    print(f"=== 日志解析：web/files/app 事件 {len(web)} 条，数据库审计事件 {len(mysql)} 条 ===\n")
    print(f"{'规则文件':34s} {'级别':9s} {'命中':>4s}  说明")
    print('-' * 96)
    fired = 0
    total = 0
    for path in sorted(glob.glob('/root/lab/detection/sigma/*.yml')):
        rule = yaml.safe_load(open(path, encoding='utf-8'))
        total += 1
        logs = rule.get('logsource', {})
        if logs.get('product') == 'mysql':
            events = mysql
        else:
            events = web
        hits, note = evaluate(rule, events)
        n = len(hits)
        if n:
            fired += 1
            if isinstance(hits[0], dict):   # 普通规则命中的是事件
                sample = hits[0].get('uri') or hits[0].get('argument') or ''
                note = (note + ' ' + f"例: {sample[:60]}").strip()
            # 聚合规则命中的是分组的键（比如 IP），note 里已经写好了
        print(f"{path.split('/')[-1]:34s} {rule.get('level','-'):9s} {n:>4d}  {note}")
    print('-' * 96)
    print(f"共 {total} 条规则，{fired} 条在本环境的真实日志上命中")
    return 0 if fired >= 5 else 1


if __name__ == '__main__':
    sys.exit(main())
