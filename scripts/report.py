#!/usr/bin/env python3
# 从日志中心自动生成演练事件时间线（Markdown 报告）
# 用法：python3 /root/lab/scripts/report.py
# 产物：/root/lab/docs/reports/incident-<时间戳>.md
#
# 和 docs/step4-blue-team.md 里手写的时间线互补：
#   手写那份是给人读的复盘；这份是脚本按规则跑出来的，可以随时重生成、不会过期。

import glob
import importlib.util
import os
import re
import sys

import yaml

SPEC = importlib.util.spec_from_file_location('sc', '/root/lab/scripts/sigma-check.py')
sc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sc)

MONTHS = {'Jan': '01', 'Feb': '02', 'Mar': '03', 'Apr': '04', 'May': '05', 'Jun': '06',
          'Jul': '07', 'Aug': '08', 'Sep': '09', 'Oct': '10', 'Nov': '11', 'Dec': '12'}


def norm(ts):
    ts = (ts or '').strip()
    m = re.match(r'(\d{2})/(\w{3})/(\d{4}):(\d{2}:\d{2}:\d{2})', ts)
    if m:
        d, mon, y, t = m.groups()
        return f"{y}-{MONTHS.get(mon, '01')}-{d} {t}"
    return ts[:19]


def collect():
    raw = sc.raw_log()
    web, mysql = sc.parse(raw)
    stats, timeline, aggregate = [], [], []
    for path in sorted(glob.glob('/root/lab/detection/sigma/*.yml')):
        rule = yaml.safe_load(open(path, encoding='utf-8'))
        name = os.path.basename(path)
        events = mysql if rule.get('logsource', {}).get('product') == 'mysql' else web
        hits, note = sc.evaluate(rule, events)
        stats.append((name, rule.get('title', ''), rule.get('level', '-'), len(hits)))
        for h in hits:
            if isinstance(h, dict):
                ev = h.get('uri') or h.get('argument') or ''
                when = norm(h.get('time'))
                who = h.get('src_ip') or h.get('user_host', '')
                timeline.append((when, name, rule.get('level', '-'), who, ev))
        if note:   # 聚合类规则：每轮只记一条说明，不按命中的键重复
            aggregate.append((name, note))
    timeline.sort(key=lambda x: x[0])
    return stats, timeline, aggregate, len(web), len(mysql)


def main():
    stats, timeline, aggregate, nweb, nmysql = collect()
    outdir = '/root/lab/docs/reports'
    os.makedirs(outdir, exist_ok=True)
    stamp = __import__('datetime').datetime.now().strftime('%Y%m%d-%H%M%S')
    path = f'{outdir}/incident-{stamp}.md'

    lines = []
    lines.append('# 演练事件时间线（自动生成）')
    lines.append('')
    lines.append(f'- 生成时间：{stamp}')
    lines.append(f'- 数据来源：日志中心 `/var/log/central.log`（web/files/app 事件 {nweb} 条，数据库审计事件 {nmysql} 条）')
    lines.append('- 生成方式：`python3 /root/lab/scripts/report.py`（把 `detection/sigma/*.yml` 套到真实日志上）')
    lines.append('')
    if timeline:
        lines.append(f'- 证据时间范围：{timeline[0][0]} ~ {timeline[-1][0]}（UTC）')
    lines.append('')
    lines.append('## 按规则统计')
    lines.append('')
    lines.append('| 规则 | 说明 | 级别 | 命中 |')
    lines.append('|---|---|---|---|')
    for name, title, level, n in stats:
        lines.append(f'| `{name}` | {title} | {level} | {n} |')
    lines.append('')
    if aggregate:
        lines.append('## 聚合类告警')
        lines.append('')
        for name, note in aggregate:
            lines.append(f'- `{name}`：{note}')
        lines.append('')
    lines.append('## 时间线')
    lines.append('')
    if timeline:
        # 同一类事件最多留 10 条：业务正常的连接会刷屏，把真正少见的事件盖住
        per_rule, shown, skipped = {}, [], 0
        for item in timeline:
            name = item[1]
            per_rule[name] = per_rule.get(name, 0) + 1
            if per_rule[name] <= 10:
                shown.append(item)
            else:
                skipped += 1
        lines.append('| 时间（UTC） | 规则 | 级别 | 来源 | 证据 |')
        lines.append('|---|---|---|---|---|')
        for when, name, level, who, ev in shown:
            safe = ev.replace('|', '\\|')[:110]
            lines.append(f'| {when} | `{name.replace(".yml", "")}` | {level} | {who} | `{safe}` |')
        if skipped:
            lines.append(f'| … | | | | 同类事件每类最多显示 10 条，还有 {skipped} 条未展开（见完整日志） |')
    else:
        lines.append('（没有命中，日志里暂时没有可复盘的事件）')
    lines.append('')
    lines.append('## 怎么用这份报告')
    lines.append('')
    lines.append('1. 时间线从上往下就是攻击顺序：注入 → 命令执行 → 连库 → 数据外带。')
    lines.append('2. 每条都能对应到一条检测规则，规则原文在 `detection/sigma/`。')
    lines.append('3. 需要更细的上下文时，按时间到 `/var/log/central.log` 里 grep 原始行。')

    open(path, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    print(f'报告已生成：{path}')
    print(f'  规则 {len(stats)} 条，事件 {len(timeline)} 条，聚合告警 {len(aggregate)} 条')
    return 0


if __name__ == '__main__':
    sys.exit(main())
