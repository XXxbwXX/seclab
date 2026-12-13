# 第四步：蓝队视角——只看日志，把这次攻击复盘出来

日期：2026-12-13

## 这一步做了什么

一句话：不看代码、不问红队，只凭日志，把 06:33–07:34 这一个小时的攻击还原出来，
并写出能直接跑的检测规则。

## 蓝队手上有什么日志

| 来源 | 取法 | 行数 | 覆盖时间（UTC） |
|---|---|---|---|
| web 访问日志 | `docker logs lab-web 2>/dev/null` | 124 | 06:34:18 – 07:30:55 |
| web 错误日志 | `docker logs lab-web 2>&1 >/dev/null` | 4 | 06:33:19（只有启动信息） |
| db 日志 | `docker logs lab-db` | 49 | 06:37:09 – 06:37:32（只有初始化） |
| 日志中心 | `docker exec lab-log cat /var/log/central.log` | 1 | 06:25:34（第一步手工发的 UDP 测试） |

说明：官方 php 镜像把 `access.log` 接到容器标准输出、`error.log` 接到标准错误，
所以 `docker logs` 的两个流要分开取（`2>/dev/null` 只要访问日志，`2>&1 >/dev/null` 只要错误日志）。

### 三个盲区（先说清楚，比结论更重要）

**盲区 1：登录页的注入 payload 根本不在日志里。**
Apache 用的是 combined 格式，记的是 `%h %l %u %t "%r" %>s %O "%{Referer}i" "%{User-Agent}i"`，
其中 `%r` 是请求行（方法 + URI + 协议），**不含请求体**。
所以 `username=admin' -- ` 这种免密登录，在日志里只是一行 `POST /login.php ... 302`，
和正常登录成功长得一模一样。

**盲区 2：数据库侧默认零记录。**
`general_log=0`，成功登录、查了哪些表、读了多少行，一律不记；
`log_error=stderr` 里只有启动和关闭。第三步那次横向移动，数据库这边一条痕迹都没有。

**盲区 3：日志中心是空的。**
web 容器里没有 rsyslog（只有 `/usr/bin/logger` 这个命令），compose 里也没配 logging driver，
所以 web 的日志从来没送到 10.10.20.60。`central.log` 里唯一那一条还是第一步手工发的测试报文。
（**这一条已经在本次改进里修掉了，见文末"改进落地"一节。**）

## 时间线

**时区提醒**：所有日志都是 UTC，本机是 UTC+8。下表两列都给，跨机器对时间线时别弄错。

| UTC | 北京 | 事件 | 证据 |
|---|---|---|---|
| 06:33:19 | 14:33:19 | web 启动 | 错误日志 `AH00163: Apache/2.4.65 (Debian) PHP/8.1.34` |
| 06:34:18 | 14:34:18 | 攻击机第一次摸登录页，UA 是 `curl/8.14.1` | 访问日志第 1 行 |
| 06:34:23 | 14:34:23 | `POST /login.php` 返回 302——登录成功，但**看不出是不是注入绕过的** | 第 4 行 |
| 06:34:24–06:34:27 | 14:34 | 连续 4 次 `POST /login.php` 返回 200（失败页，1896 字节） | 第 6–11 行 |
| 06:34:43 | 14:34:43 | 同一秒内 4 次 302 成功 + 1 次 200，且这次失败页是 2110 字节（比 1896 大） | 第 13–19 行 |
| 06:34:43 | 14:34:43 | `GET /index.php` 返回 1049 字节（正常是 950/951）→ 页面变大，疑似伪造出另一个身份 | 第 19 行 |
| 06:37:09–06:37:32 | 14:37 | 数据库被重建，初始化脚本重跑 | db 日志 1–49 行 |
| 06:37:42–06:37:51 | 14:37 | 重建后立刻复测，模式与第一轮完全一样 | 第 20–38 行 |
| 06:38:10 / 06:38:52 | 14:38 | 宿主浏览器（Edge）访问登录页 | 10.10.10.1 的行 |
| 06:39:37–06:39:44 | 14:39 | 又一轮复测 | 第 40–58 行 |
| 06:52:48–06:53:59 | 14:52 | 浏览器访问、`favicon.ico` 404、一次登录失败、一次 408 超时——**噪声** | 10.10.10.1 的行 |
| 07:11:48 | 15:11:48 | 登录页加载 `mascot.png`（809022 字节）——这是运维换看板娘，**不是攻击** | 第 60 行 |
| 07:14:45 | 15:14:45 | 订单查询页被系统性测试：`%` 通配符、`UNION SELECT`、单引号，漏洞版和修复版各打一遍 | 第 62–77 行 |
| 07:14:45 | 15:14:45 | `UNION SELECT ... FROM secrets` 成功，响应 1800 字节（正常查询 1456） | 第 70 行 |
| 07:15:05 | 15:15:05 | 搜"显示器"，响应 1458 字节——**和正常查询一样大，越权在日志里完全看不出来** | 第 80 行 |
| 07:17:03 | 15:17:03 | 未登录访问两个查询页，都被 302 拦回登录页 | 第 84–85 行 |
| 07:18:25–07:19:44 | 15:18 | 宿主浏览器做外观检查，其中一次把 UNION payload 打到**修复版**（1061 字节，无效） | 10.10.10.1 的行 |
| 07:23:21 / 07:28:10 / 07:30:55 | 15:23 / 15:28 / 15:30 | 三次完整重放：登录绕过 + UNION 读 secrets，每次都是 1800 字节 | 第 86–94 行 |
| 07:34:12 | 15:34:12 | 从 web 连进内网库，读 users / secrets / orders / 权限 / 账号表 | db 的 `db.log`（本步打开 general_log 后重放） |

**最关键的一条**：07:23–07:30 这三次横向移动，web 日志里只有 3 行 HTTP 请求。
"从 web 连数据库"这件事在 web 日志里**不存在**——因为这次演练里它是用 `docker exec` 模拟的，
不是通过 HTTP 进来的。真实场景里如果走 webshell，会在错误日志或文件完整性上留痕，
但访问日志里同样不会出现"连数据库"这一行。

## 拿红队记录对照：哪些能查出来，哪些查不出来

| 红队实际做的 | 蓝队从日志能判断到什么 |
|---|---|
| 登录页注入绕过 | **看不到 payload**。只能看到"成功 17 次 / 失败 15 次"这个异常比例 |
| UNION 读 secrets | **完全可见**，payload 原样留在 URI 里 |
| `%` 通配符匹配全部订单 | 可见（`q=%25`） |
| 报错回显 | 只能靠响应体变大推测（2110 字节 vs 正常失败页 1896） |
| 越权读别人的订单 | **看不出来**，响应大小和正常查询一样 |
| 横向连内网数据库 | **看不出来**，web 无痕，db 默认不记 |
| 往 db 磁盘写文件 | **看不出来**，除非做文件完整性检查 |

结论：日志能抓住"注入"，抓不住"越权"和"横向移动"。后两者得靠权限设计和网络隔离从根上解决。

## 检测规则

### 可执行版（已在本环境验证）

脚本：`scripts/step4-detect.sh`，从日志中心取日志跑 16 条规则（R1–R9 看 web，R10–R13 看数据库审计，R14–R16 看 files 和命令注入）。运行：

```bash
bash /root/lab/scripts/step4-detect.sh
```

| 编号 | 规则 | 命中 | 说明 |
|---|---|---|---|
| R1 | URI 含 `UNION SELECT` / `%27` / `--+` | 8 | **含 3 条误报**：打在修复版上的无效尝试 |
| R2 | 访问敏感对象（secrets / information_schema / mysql.user / load_file / outfile） | 6 | |
| R3 | `q=%25` 通配符滥用 | 5 | |
| R4 | 登录失败(200) / 成功(302) 次数 | 攻击机 失败 15 / 成功 17 | 正常用户是 1 / 1，差距悬殊 |
| R5 | 响应体大小排行 | 1800 vs 正常 1456 | |
| R6 | User-Agent 统计 | `curl/8.14.1` 94 条 | 工具指纹 |
| R7 | 来源 IP 请求数 | 10.10.10.10 = 94，10.10.10.1 = 30 | |
| R8 | 未登录访问受保护页（302） | 4 | 低危 |
| R9 | **注入特征 + 响应体 > 1700 字节** | 4 | **零误报**，4 条全是成功读出 secrets |
| R10 | 数据库远程连接（`cmd=Connect` 且来源不是 localhost） | 3 | 含 1 条正常业务连接 |
| R11 | 敏感查询（系统表 / 机密表 / 权限 / 文件读写） | 6 | 含 1 条运维自己查的误报 |
| R12 | 全表读取（`FROM corp.*` 且没有 WHERE） | 7 | 含 4 条运维自己查的误报 |
| R13 | **同一 thread 内 远程连接 + 敏感/全表查询** | 7 | **零误报**，全是攻击者 |
| R14 | files 上的机密文件被下载（.csv/.txt 等且状态 200） | 1 | 数据外带 |
| R15 | URL 参数里出现命令分隔符（分号、竖线、反引号、`$(`） | 6 | 命令注入 |
| R16 | URL 里同时出现 curl/wget 和 http | 1 | 落地脚本 |

（R1–R9 的命中数来自日志集中化之前那次运行，容器重建后日志清零。R10–R13 是数据库审计规则，
R14–R16 是给 files 访问日志和命令注入新加的，都在日志集中化之后。）

R9 是降噪的关键。R1 命中 8 条，其中 3 条是打在修复版上的无效尝试；
加上"响应体明显变大"这个条件后只剩 4 条，全部是真攻击：

```
10.10.10.10 - - [13/Dec/2026:07:14:45 +0000] "GET /search.php?q=%27+UNION+SELECT+1%2c1%2cnote%2c0+FROM+secrets+--+ HTTP/1.1" 200 1800 "-" "curl/8.14.1"
10.10.10.10 - - [13/Dec/2026:07:23:21 +0000] "GET /search.php?q=%27+UNION+SELECT+1%2c1%2cnote%2c0+FROM+secrets+--+ HTTP/1.1" 200 1800 "-" "curl/8.14.1"
10.10.10.10 - - [13/Dec/2026:07:28:10 +0000] "GET /search.php?q=%27+UNION+SELECT+1%2c1%2cnote%2c0+FROM+secrets+--+ HTTP/1.1" 200 1800 "-" "curl/8.14.1"
10.10.10.10 - - [13/Dec/2026:07:30:55 +0000] "GET /search.php?q=%27+UNION+SELECT+1%2c1%2cnote%2c0+FROM+secrets+--+ HTTP/1.1" 200 1800 "-" "curl/8.14.1"
```

### 数据库侧检测（实测）

默认配置下数据库什么都不记。打开 general_log 后重放一次横向移动，数据库侧能看到：

```
Time                 Id Command    Argument
2026-12-13T07:34:12.052837Z	   62 Connect	root@10.10.20.20 on  using TCP/IP
2026-12-13T07:34:12.053982Z	   62 Query	SELECT user() AS db_user, @@hostname AS db_host, @@port AS port, version() AS version
2026-12-13T07:34:12.054843Z	   62 Query	SHOW DATABASES
2026-12-13T07:34:12.058976Z	   62 Query	SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema='corp' ORDER BY table_name
2026-12-13T07:34:12.061495Z	   62 Query	SELECT id, username, password, role FROM corp.users
2026-12-13T07:34:12.061926Z	   62 Query	SELECT id, note FROM corp.secrets
2026-12-13T07:34:12.062332Z	   62 Query	SELECT id, user_id, product, amount FROM corp.orders
2026-12-13T07:34:12.062801Z	   62 Query	SHOW GRANTS
2026-12-13T07:34:12.063338Z	   62 Query	SELECT user, host FROM mysql.user
2026-12-13T07:34:12.064144Z	   62 Quit
```

能记到三件事：**谁**（`root@10.10.20.20`）、**从哪来**（web 的内网网卡）、**跑了什么 SQL**。
第二列的 `62` 是连接 ID，可以把同一个会话的所有语句串起来。
这正好补上 web 日志里看不到的横向移动。

（演示完我已经把 `general_log` 关回去了；这个开关是运行时设置，重启数据库就恢复默认。）

### Sigma 规则草稿

下面四条是按 Sigma 格式写的，**没有在 Elastic / Splunk 上实际跑过**，字段名要按实际日志解析方式调整。

```yaml
title: Web 访问日志中的 SQL 注入尝试（UNION SELECT）
status: experimental
description: URI 中出现 UNION SELECT、单引号或 SQL 注释符
logsource:
    category: webserver
detection:
    selection:
        uri|re: '(?i)(union(\s|\+|%20)+select|%27|--(\s|\+))'
    condition: selection
level: high
tags:
    - attack.initial-access
    - attack.t1190
```

```yaml
title: 登录接口短时间内大量失败
status: experimental
logsource:
    category: webserver
detection:
    selection:
        uri: '/login.php'
        method: POST
        status: 200
    condition: selection | count() by src_ip > 10
level: medium
```

```yaml
title: MySQL 出现远程 root 连接
status: experimental
logsource:
    product: mysql
    service: general_log
detection:
    selection:
        Command: Connect
        Argument|re: 'root@(?!localhost)'
    condition: selection
level: high
```

```yaml
title: MySQL 敏感查询（系统表、机密表、写文件）
status: experimental
logsource:
    product: mysql
    service: general_log
detection:
    selection:
        Command: Query
        Argument|contains:
            - 'mysql.user'
            - 'information_schema'
            - 'FROM corp.secrets'
            - 'INTO OUTFILE'
            - 'LOAD_FILE'
    condition: selection
level: high
```

后两条要靠 general_log 第二列的连接 ID 做关联：同一个 ID 下先 `Connect` 再一串敏感 `Query`，
就是一次完整的横向移动。

## 改进建议（按优先级）

| # | 问题 | 建议 |
|---|---|---|
| 1 | web 日志完全没进日志中心 | 装 rsyslog 转发，或给 web 服务配 docker logging driver（syslog → 10.10.20.60:514） |
| 2 | 日志只在容器里，容器一重建就没了 | 日志必须落盘 + 集中留存，别只靠 `docker logs` |
| 3 | 数据库 `general_log=0` | 开启查询日志或用审计插件，至少记录连接来源和账号 |
| 4 | 登录接口没有应用层审计 | 访问日志不记 POST body，登录成功/失败、用户名、来源 IP 要由应用自己写审计日志 |
| 5 | 没有 WAF | 至少对 `UNION SELECT`、`information_schema`、注释符做拦截 |
| 6 | 越权、横向移动靠日志查不出来 | 从根上修：预编译语句、归属条件、最小权限账号、网络只放行必要端口（见第二、三步） |
| 7 | 日志时间全是 UTC，和本机差 8 小时 | 统一时区并做时间同步，跨机器对时间线时先换算 |

## 局限

- 横向移动现在有真实入口了：`tools.php` 的命令注入（见 `docs/step2c-tools.md`）。
  web 日志里能看到 `tools.php?host=127.0.0.1%3b+id` 这种 payload，R15、R16 都命中。
- app 和 files 的访问日志也已经接入日志中心（`tag: app` / `tag: files`），
  files 上的机密文件下载现在能被 R14 抓到。
- Sigma 规则只是草稿，没在真实 SIEM 上验证过。
- 没做文件完整性检查，db 容器里那个 `lab-proof.txt` 是手工翻出来的。


## 时间线可以自动生成

上面那张时间线是我对着日志手写的。手写的好处是有判断——知道哪条是攻击、哪条是业务噪声；
坏处是会过期，环境一重建、日志一变，就没人愿意重写。

所以补了个脚本 `scripts/report.py`：把 `detection/sigma/*.yml` 套到日志中心的真实日志上，
按时间排序生成一份 Markdown，落到 `docs/reports/incident-<时间>.md`。

```bash
python3 /root/lab/scripts/report.py
# 报告已生成：/root/lab/docs/reports/incident-20261213-191218.md
#   规则 7 条，事件 636 条，聚合告警 1 条
```

报告结构（节选）：

```
# 演练事件时间线（自动生成）

- 数据来源：日志中心 /var/log/central.log（web/files/app 事件 1185 条，数据库审计事件 20885 条）
- 证据时间范围：2026-12-13 09:44:37 ~ 2026-12-13 11:10:32（UTC）

## 按规则统计
| web-sql-injection.yml       | Web 访问日志中的 SQL 注入尝试 | high | 8 |
| web-command-injection.yml   | Web 参数中的命令注入特征     | critical | 59 |

## 时间线
| 2026-12-13 09:44:37 | web-sql-injection | high | 10.10.10.10 | /search.php?q=%27+UNION+SELECT… |
```

两个设计取舍：

- **每类事件最多显示 10 条**。业务正常连库会产生几百条 `mysql-remote-root-connect`，
  不限制的话，真正少见的事件（命令注入、落地脚本）会被刷到看不见。
- **报告里含攻击 payload**，所以 `docs/reports/` 和日志一样进了 `.gitignore`，不公开。

手写那份和自动这份各管一头：手写讲因果，自动保证不过期。

## 用到的脚本

| 文件 | 作用 |
|---|---|
| `scripts/step4-detect.sh` | 从日志中心取四路日志，跑 16 条检测规则，输出命中行和统计 |
| `scripts/sigma-check.py` | 把 7 条 Sigma 规则套到真实日志上，验证规则会不会真命中 |
| `scripts/report.py` | 生成事件时间线报告（`docs/reports/incident-*.md`） |
| `scripts/step5-replay.sh` | 重放一次完整攻击（登录失败、注入绕过、UNION、通配符、越权、修复版对照、未登录访问），用来验证日志链路 |
| `scripts/dbaudit-collector.sh` | 数据库查询日志采集器：读 `mysql.general_log`，打到 stdout，由 syslog driver 送日志中心 |
## 改进落地：把 web 和 db 的日志接入日志中心

上面"改进建议"第 1 条已经做掉了，记录如下。

### 改了什么

`docker-compose.yml` 里给 web 和 db 各加一段 logging 配置：

```yaml
    logging:
      driver: syslog
      options:
        syslog-address: udp://10.10.20.60:514
        syslog-format: rfc5424
        tag: "web"
```

不用改镜像：日志由 docker 守护进程直接发 UDP。宿主在 10.10.20.0/24 上有 10.10.20.1 这块网卡，
能直连日志中心（实测发一条 UDP，`central.log` 里能收到）。

### 验证

重放一次攻击（`scripts/step5-replay.sh`），再跑检测脚本：

```
### 蓝队检测：日志中心 /var/log/central.log ###
原始行数：53
其中 web 访问日志：14
其中 db 日志：28

----- R4 登录行为：失败(200) 与 成功(302) 次数，按来源 IP -----
  10.10.10.10  失败=3  成功=1

----- R9 高危：注入特征 + 响应体明显变大（>1700 字节，疑似读出额外数据）-----
  10.10.10.10 - - [13/Dec/2026:09:44:37 +0000] "GET /search.php?q=%27+UNION+SELECT+1%2c1%2cnote%2c0+FROM+secrets+--+ HTTP/1.1" 200 1800 "-" "curl/8.14.1"
  命中行数：1
```

链路是通的：攻击 → web 访问日志 → syslog driver → 日志中心 → 检测脚本命中。

### 踩的坑：RFC3164 的时间戳会偏移 8 小时

第一版用的是 `syslog-format: rfc3164`，结果日志中心记成：

```
2026-12-13T17:43:33+00:00 xbw123 web[311]: 10.10.10.10 - - [13/Dec/2026:09:43:33 +0000] "GET /login.php HTTP/1.1" 200 1919 "-" "curl/8.14.1"
```

信封时间是 `17:43:33+00:00`，而真实 UTC 是 `09:43:33`——**差了 8 小时**。
原因：RFC3164 的时间戳不带时区，docker 按宿主本地时间（UTC+8）写，rsyslog 在容器里按 UTC 解析。

改成 `rfc5424`（时间戳带时区偏移）后：

```
2026-12-13T17:44:01+08:00 xbw123 web[311] 10.10.10.10 - - [13/Dec/2026:09:44:01 +0000] "GET /login.php HTTP/1.1" 200 1919 "-" "curl/8.14.1"
```

同一时刻，偏移写明了，跨源关联才不会错。

### 副作用

- **改 logging 配置必须重建容器，旧日志会丢**。重建前那 124 行访问日志已经存到
  `docs/evidence/web-access-before-centralization.log`（db 日志和错误日志同理）。
  这正好印证了建议 2：日志不落盘就是不可靠。
- `docker logs lab-web` 还能用（Docker 29 对远程 driver 做了本地双写），但蓝队现在应该读日志中心。

### 还没解决的

- ~~数据库的查询日志进不了日志中心~~ → **已解决**，见下面"第三次改进"（改用 `log_output=TABLE` + 采集器）。
- ~~`central.log` 自己也在容器里，没挂卷~~ → **已解决**，见下面"第二次改进"。

### 第二次改进：给日志中心挂卷，日志落盘

`central.log` 原来只在容器里，日志中心一重建就全丢。现在给 log 服务挂了一个宿主目录：

```yaml
  log:
    volumes:
      - ./log/data:/var/log
```

**迁移时有个坑**：挂上卷之后，新容器看到的是宿主机上那个空目录，历史日志不会自己冒出来。
所以要先拷出来再重建：

```bash
mkdir -p log/data
docker cp lab-log:/var/log/central.log log/data/central.log
docker compose up -d log
```

**验证**（先产生 2 条新日志，再强制重建一次）：

```
当前行数：55

===== 强制重建 log 容器 =====
 Container lab-log  Recreated

总行数：55
--- 最早的 53 行是否原样（md5 应为 547310babc3b2bfcc5fa88fec3056d38）---
547310babc3b2bfcc5fa88fec3056d38  -
--- 重建前那条 persist-test-1 还在吗 ---
1
--- 宿主机文件 ---
55 log/data/central.log
```

结论：重建之后，历史 53 行的 md5 一点没变，重建前刚产生的 2 条也在，宿主机上能直接看到文件。
重建完 web 的转发照常工作（日志中心马上收到新的访问记录）。

现在整条链路是：web / db → syslog driver → 日志中心 → `log/data/central.log`（宿主机上的文件）。
### 第三次改进：数据库查询日志用 log_output=TABLE 采集

前面"还没解决的"第一条（数据库查询日志进不了日志中心）现在也解决了。

**为什么写文件不行**：`general_log` 写的是容器里的文件 `/var/lib/mysql/db.log`，
而 docker 的 syslog driver 只收 stdout/stderr，所以怎么配都收不到；
MySQL 也没有"把 general_log 写到 stderr"这个选项。

**改法**：让 MySQL 把查询日志写进 `mysql.general_log` 表，
再用一个采集器容器定时读这张表、打到自己的 stdout——它同样配了 syslog driver，于是自动落到日志中心。

```yaml
  db:
    # 查询日志写进 mysql.general_log 表，由 dbaudit 容器采集
    command: --log-output=TABLE --general-log=1

  dbaudit:
    image: mysql:8.0
    container_name: lab-dbaudit
    entrypoint: ["bash", "/collector.sh"]
    volumes:
      - ./scripts/dbaudit-collector.sh:/collector.sh:ro
      - ./log/state:/state
    logging:
      driver: syslog
      options:
        syslog-address: udp://10.10.20.60:514
        syslog-format: rfc5424
        tag: "dbaudit"
    networks:
      intranet:
        ipv4_address: 10.10.20.61
```

采集器每 5 秒查一次新记录，输出成一行一条：

```
db-audit time=2026-12-13 09:53:46.236260 thread=20 cmd=Query user=root[root] @ [10.10.20.20] sql=SELECT id, note FROM corp.secrets
```

**验证**：重放一次横向移动（`step3-pivot.php` + `step3-file.php`），再跑检测脚本，
新增的 4 条 SQL 审计规则全部命中：

```
----- R10 数据库远程连接（cmd=Connect 且来源不是 localhost）-----
  命中行数：3
----- R11 敏感查询（系统表 / 机密表 / 权限 / 文件读写）-----
  命中行数：6
----- R12 全表读取（FROM corp.* 且没有 WHERE）-----
  命中行数：7
----- R13 关联：同一个 thread 里 远程连接 + 敏感/全表查询 -----
  命中行数：7
```

R13 是关键：R11、R12 单独用会误报（我自己用 localhost 查 `corp.secrets`、`corp.users` 也命中），
叠加"这个 thread 必须是远程连接"之后，7 条全是攻击者的（thread 20、21），零误报——
和 web 侧 R1 → R9 的降噪思路一样。

**顺带补上了一个盲区**：登录页的注入 payload 在 web 访问日志里看不到（POST body 不记）。
09:51:41 那次浏览器登录，web 日志只有一行 `POST /login.php 200`，而审计日志里是完整 SQL：

```
db-audit time=2026-12-13 09:51:41.584909 thread=25 cmd=Query user=root[root] @ [10.10.20.20] sql=SELECT id, username, role FROM users WHERE username = 'admin", ' AND password = '1111'
```

注入进去的用户名原样躺在里面。

**两个坑**：

1. **采集器会采到自己**。它每 5 秒查一次 `mysql.general_log`，这些查询本身也会被写进表里。
   采集器按来源 IP（10.10.20.61）过滤掉自己的记录，日志中心里自采记录是 0 条；
   但表还是会涨——现在 206 行里有 160 行是采集器自己的（约 78%）。
2. **补发会造成重复**。采集器第一次启动会把全部历史补发一遍，游标（`log/state/cursor`）丢了也会。
   我上线游标时补发过一次，日志中心里每条记录出现了两遍。
   所以检测脚本按整行去重（`event_time + thread + cmd` 相同就是同一条记录），去重后计数才准。

**定期清理**：

`mysql.general_log` 是 CSV 引擎，不清理会一直涨。采集器现在每 `CLEAN_EVERY` 轮（默认 12 轮，约 1 分钟）清一次。

清理有两个约束：

1. **日志表不能用 DELETE**。实测 `DELETE FROM mysql.general_log` 报
   `ERROR 1556 (HY000): You can't use locks with log tables`，只能用 `TRUNCATE`。
2. **TRUNCATE 是整表清空**，所以清之前必须确认没有还没采集的记录。采集器先查一遍
   `SELECT COUNT(*) ... WHERE event_time > 游标 AND user_host NOT LIKE '%10.10.20.61%'`（排除自己），
   结果是 0 才清；不是 0 就跳过这一轮，等下一轮采完再说。

验证（部署后观察 3 分钟）：

```
第 1 次（10:03:50 UTC）表行数=64
第 2 次（10:04:27 UTC）表行数=92
第 3 次（10:04:57 UTC）表行数=16
第 4 次（10:05:27 UTC）表行数=44
第 5 次（10:06:02 UTC）表行数=16
第 6 次（10:06:33 UTC）表行数=44

2026-12-13T18:04:41+08:00 xbw123 dbaudit[311] db-audit 已清理 mysql.general_log（游标 2026-12-13 10:04:41.566631）
2026-12-13T18:05:46+08:00 xbw123 dbaudit[311] db-audit 已清理 mysql.general_log（游标 2026-12-13 10:05:46.448416）
2026-12-13T18:06:47+08:00 xbw123 dbaudit[311] db-audit 已清理 mysql.general_log（游标 2026-12-13 10:06:47.486827）
```

表行数稳定在几十行，清理之后采集照常——日志中心里 10:06:34 的新记录照样收到。

清理之后重跑检测脚本，规则仍然命中：

```
----- R10 数据库远程连接（cmd=Connect 且来源不是 localhost）-----
  命中行数：3
----- R11 敏感查询（系统表 / 机密表 / 权限 / 文件读写）-----
  命中行数：7
----- R12 全表读取（FROM corp.* 且没有 WHERE）-----
  命中行数：7
----- R13 关联：同一个 thread 里 远程连接 + 敏感/全表查询 -----
  命中行数：7
```

R13 还是 7 条、全是攻击者；R11 从 6 变成 7，多出来那条是我自己查 `information_schema.tables` 确认表引擎的
localhost 查询，被 R13 的"远程连接"条件正确排除。

**还没解决的**：

- 清理是整表 TRUNCATE，从"查完未采集数"到"执行 TRUNCATE"之间那几毫秒里进来的记录会丢。
  演练环境可以接受；生产环境应该用 MySQL 审计插件，它能按账号、按语句类型过滤，
  也不会把采集器自己的查询记进去。
- `general_log` 是 CSV 引擎，TRUNCATE 要重写整个文件，表很大时清理本身会变慢。
- 游标存在宿主机文件里。如果数据库被整个重建（数据卷重置），旧游标可能比新记录的时间还新，
  会跳过一段记录，需要手动删掉 `log/state/cursor`。
