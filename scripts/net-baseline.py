#!/usr/bin/env python3
# 网络连接基线检查：看每台容器此刻连了谁，和拓扑策略比对
#
# 为什么要有这一层：日志只能证明"谁访问了服务"，证明不了"哪台机器在跟哪台机器通"。
# 横向移动、C2 回连这类行为，在连接层面最直观。
#
# 数据来源：容器里的 /proc/net/tcp（不需要装任何工具）。只覆盖 TCP，UDP 留空。
# 用法：python3 /root/lab/scripts/net-baseline.py
# 退出码：0 = 没有越权连接；1 = 发现越权

import re
import subprocess
import sys

CONTAINERS = ['lab-attacker', 'lab-web', 'lab-app', 'lab-files', 'lab-files-fixed',
              'lab-db', 'lab-dbaudit', 'lab-log']

# 拓扑策略：谁可以连谁。不在表里的一律算越权
ALLOW = {
    ('attacker', 'web', 80),
    ('web', 'db', 3306),
    ('web', 'files', 80),
    ('web', 'app', 8000),
    ('dbaudit', 'db', 3306),
}


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def ip_of(name):
    out = sh(f"docker inspect -f '{{{{range .NetworkSettings.Networks}}}}{{{{.IPAddress}}}} {{{{end}}}}' {name}")
    return [ip for ip in out.split() if ip]


def hex_ip(h):
    return '.'.join(str(int(h[i:i + 2], 16)) for i in (6, 4, 2, 0))


def connections(name):
    raw = sh(f"docker exec {name} cat /proc/net/tcp 2>/dev/null")
    rows = []
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != '01':      # 01 = ESTABLISHED
            continue
        lip, lport = parts[1].split(':')
        rip, rport = parts[2].split(':')
        rows.append((hex_ip(lip), int(lport, 16), hex_ip(rip), int(rport, 16)))
    return rows


def main():
    ip2name = {}
    for c in CONTAINERS:
        for ip in ip_of(c):
            ip2name[ip] = c.replace('lab-', '')

    print('=== 网络连接基线检查（只看 ESTABLISHED 的 TCP）===')
    print(f"{'容器':12s} {'本地':22s} {'远端':22s} 判定")
    print('-' * 88)
    total, bad = 0, 0
    for c in CONTAINERS:
        me = c.replace('lab-', '')
        for lip, lport, rip, rport in connections(c):
            them = ip2name.get(rip)
            if them is None:
                continue                      # 宿主或其他网络，不在策略里
            if lip == rip:
                continue                      # 本机回环
            total += 1
            if (me, them, rport) in ALLOW:
                verdict = f'允许（{me} → {them}:{rport}）'
            else:
                verdict = f'越权！策略里没有 {me} → {them}:{rport}'
                bad += 1
            print(f"{me:12s} {lip + ':' + str(lport):22s} {rip + ':' + str(rport):22s} {verdict}")
    print('-' * 88)
    print(f'共 {total} 条容器间连接，越权 {bad} 条')
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
