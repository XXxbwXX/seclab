# 企业仿真攻防演练环境

一套用 Docker 搭的小型"模拟公司"，用来练两件事：

- **红队视角**：从外网打进去，拿到内网的核心数据
- **蓝队视角**：只看日志，把这次攻击重新找出来

全部跑在本机 WSL2 里，端口只绑定 127.0.0.1，不暴露到公网。

**想快速了解**：先看 `docs/00-overview.md`（全链路复盘，一页纸讲完攻击链、痕迹和修复）。
**准备面试**：看 `docs/interview-qa.md`（21 个常见问题 + 建议答法 + 证据出处）。
**写简历 / 演示**：看 `docs/resume-and-demo.md`（简历条目 + 10 分钟演示脚本 + 演示前的坑）。
**要公开发布**：看 `docs/public/README.md`（对外说明版），推送前先跑 `scripts/publish-check.sh`。

## 网络拓扑

```
                ┌──────────────┐
                │   attacker   │  攻击机（外网）
                │  10.10.10.10 │
                └──────┬───────┘
                       │  dmz 网段 10.10.10.0/24（可上网）
                       ▼
                ┌──────────────┐
                │     web      │  边界 Web 服务器（双网卡）
                │  10.10.10.20 │
                │  10.10.20.20 │
                └──────┬───────┘
                       │  intranet 网段 10.10.20.0/24（不可上网）
        ┌──────────────┼──────────────┬──────────────┐
        ▼              ▼              ▼              ▼
  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
  │   app    │   │  files   │   │    db    │   │   log    │
  │10.10.20.30│  │10.10.20.40│  │10.10.20.50│  │10.10.20.60│
  └──────────┘   └──────────┘   └──────────┘   └──────────┘
   内部应用        文件服务器       数据库        日志中心
```

**关键点**：`web` 是唯一同时接两张网的机器。攻击机只能碰到 `web`，
必须先拿下 `web`，才能从它身上跳进内网——这就是后面"横向移动"的入口。

## 机器清单

| 名称 | 容器名 | IP | 角色 | 镜像 |
|---|---|---|---|---|
| attacker | lab-attacker | 10.10.10.10 | 攻击机，预装 nmap / curl / nc / dig / python3 | lab-attacker:latest（alpine 3.20 自建） |
| web | lab-web | 10.10.10.20 / 10.10.20.20 | 边界 Web 服务器 | lab-web:latest（php:8.1-apache 自建，装了 pdo_mysql） |
| app | lab-app | 10.10.20.30 | 内部应用服务器（8000 端口） | python:3.11-alpine |
| files | lab-files | 10.10.20.40 | 文件服务器，存着"机密文件"（无认证，漏洞版） | nginx:alpine |
| files-fixed | lab-files-fixed | 10.10.20.41 | 文件服务器修复版：同一个目录，加了基础认证 | nginx:alpine |
| db | lab-db | 10.10.20.50 | MySQL 数据库，存着用户和订单 | mysql:8.0 |
| log | lab-log | 10.10.20.60 | 日志中心，**UDP** 514 收日志 | lab-log:latest（alpine 3.20 + rsyslog 自建） |
| dbaudit | lab-dbaudit | 10.10.20.61 | 数据库查询日志采集器 | mysql:8.0（跑 `scripts/dbaudit-collector.sh`） |

**日志**：三种日志都汇总到日志中心（UDP 514，RFC5424）——web 访问日志、db 错误日志走 docker syslog driver；
db 查询日志由 `dbaudit` 采集器读 `mysql.general_log` 表之后送出。
蓝队直接看 `docker exec lab-log cat /var/log/central.log`（宿主机上对应 `log/data/central.log`）。

## 常用命令

```bash
cd /root/lab

docker compose up -d          # 启动全部机器（改过 Dockerfile 用 up -d --build）
docker compose ps             # 看状态
docker exec -it lab-attacker sh   # 进入攻击机
docker exec -it lab-web bash      # 进入 Web 服务器
docker compose down           # 停止并删除容器
docker compose down -v        # 连数据卷一起清空（数据库数据也会没）

# 从零重建：删干净再拉起，用来验证这套环境能不能重跑（实测约 20 秒，含数据库初始化）
docker compose down -v && docker compose up -d

# 一键验收：把 51 项检查全跑一遍，输出通过 / 失败
bash /root/lab/scripts/verify-all.sh

# 发布前检查：确认漏洞版代码、攻击脚本、口令都没漏
bash /root/lab/scripts/publish-check.sh

# 文档自检：文档里的验收项数是否一致、引用的文件是否都存在
bash /root/lab/scripts/doc-check.sh

# 静态检查：所有 PHP / Shell / Python 文件的语法
bash /root/lab/scripts/static-check.sh

# 文件完整性检查（发现 webshell / 落盘文件）
bash /root/lab/scripts/fim-check.sh

# 告警投递（跑检测 + FIM，汇总成 JSON 推到 Webhook）
WEBHOOK_URL=http://10.10.10.10:9000/hook bash /root/lab/scripts/alert.sh

# 常驻告警（带聚合/抑制：只报新增命中、文件变化和心跳）
ALERT_EVERY=300 WEBHOOK_URL=http://10.10.10.10:9000/hook bash /root/lab/scripts/alertd.sh
```

## 进度

- [x] 第一步：网络骨架 + 八台机器 + 数据就位 + 隔离生效（`docs/step1-acceptance.md`）
- [x] 第二步（上）：漏洞版登录页 + 注入实测（`docs/step2-login.md`）
- [x] 第二步（下）：订单查询页，漏洞版 + 修复版对比（`docs/step2-search.md`）
- [x] 第二步（补）：修复版登录页，修掉 5 个问题 + 口令改哈希 + 应用层登录审计（`docs/step2-login-fixed.md`）
- [x] 第二步（再补）：网络诊断页命令注入 + 修复版，横向移动改成真实链路（`docs/step2c-tools.md`）
- [x] 第三步：横向移动 + 内网其他机器补测（`docs/step3-lateral.md`）
- [x] 第四步：蓝队视角，从日志复盘攻击 + 检测规则（`docs/step4-blue-team.md`）
- [x] 第五步：检测工程化，文件完整性检查 + 7 条 Sigma 规则 + 告警投递与常驻（`docs/step5-detection-eng.md`）
- [x] 第六步：网络连接基线，按拓扑策略判越权（`docs/step6-network-baseline.md`）
- [x] 登录加固续：验证码、按 IP 限速、TOTP 两步验证（`docs/step2-login-fixed.md`）

## 容易踩的坑

1. **日志中心只收 UDP 514**。用 TCP 去探测 10.10.20.60:514 一定失败，那是正常的。
   正确验证方式：从 web 容器发一条 UDP 报文
   `docker exec lab-web bash -c 'echo "<13>test" > /dev/udp/10.10.20.60/514'`，
   再看 `docker exec lab-log cat /var/log/central.log`。
2. **WSL 关掉最后一个窗口会连带停掉容器**。保活做法：
   在 Windows PowerShell 里跑
   `Start-Process wsl.exe -ArgumentList '-d','Ubuntu-22.04','-e','sleep','infinity' -WindowStyle Hidden`。
3. **数据库数据在匿名卷里**。`docker compose down` 不会清空它，
   改了 `db/init/01-init.sql` 之后必须 `docker compose rm -f -v db` 再 `up -d`，初始化脚本才会重跑。
4. **中文乱码先看 `hex()`**，不要相信终端显示（详见 `docs/step2-login.md` 坑 2）。
5. **web 的 Apache 日志不在文件里**。`/var/log/apache2/access.log` 是指向 `/dev/stdout` 的符号链接，
   `docker exec lab-web tail` 它会一直卡住不返回。要看访问日志用 `docker logs lab-web`。
6. **`docker logs` 的两个流要分开取**。访问日志在 stdout、错误日志在 stderr：
   `docker logs lab-web 2>/dev/null` 只要访问日志，`docker logs lab-web 2>&1 >/dev/null` 只要错误日志。
7. **docker 的 syslog driver 要用 `rfc5424`**。`rfc3164` 的时间戳不带时区，docker 按宿主本地时间写、
   rsyslog 按 UTC 解析，日志中心里的时间会偏移 8 小时。
8. **改 logging 配置要重建容器，旧日志会丢**。重建前先把 `docker logs` 存成文件。
9. **给容器挂卷后，新容器看到的是宿主机上的空目录**。历史文件要先 `docker cp` 出来再重建，否则等于清空。
10. **日志采集器会采到自己**。它查 `mysql.general_log` 的语句也会被记进表里，输出时要按自己的 IP 过滤；
    游标（`log/state/cursor`）丢了会重复补发历史，检测端要按整行去重。
11. **`mysql.general_log` 不能 DELETE**（`ERROR 1556: You can't use locks with log tables`），只能 `TRUNCATE`；
    而 TRUNCATE 是整表清空，所以清之前要先确认没有未采集的记录——采集器已经做了这个检查，
    清理间隔用环境变量 `CLEAN_EVERY` 控制（默认 12 轮，约 1 分钟）。

## 目录结构

```
lab/
├── docker-compose.yml     # 一条命令拉起整套环境
├── attacker/Dockerfile    # 攻击机镜像（预装工具）
├── web/Dockerfile         # Web 镜像（编译安装 pdo_mysql）
├── log/Dockerfile         # 日志中心镜像
├── log/rsyslog.conf       # 日志中心配置
├── log/data/              # 日志中心的 central.log（挂载到容器 /var/log，重建不丢）
├── log/state/             # 数据库审计采集器的游标文件
├── web/src/               # Web 源码
│   ├── index.php          #   首页
│   ├── config.php         #   数据库连接
│   ├── login.php          #   登录页（漏洞版）
│   ├── login.fixed.php    #   登录页（修复版）
│   ├── mfa.php            #   两步验证（动态码）
│   ├── totp.php           #   TOTP 算法（RFC 6238）
│   ├── tools.php          #   网络诊断（漏洞版，命令注入）
│   ├── tools.fixed.php    #   网络诊断（修复版）
│   ├── logout.php         #   退出登录
│   ├── search.php         #   订单查询（漏洞版）
│   ├── search.fixed.php   #   订单查询（修复版）
│   └── assets/            #   样式和看板娘
├── app/srv/               # 内部应用的文件
├── files/srv/             # 文件服务器上的"机密文件"
├── files/fixed/           # 修复版文件服务器配置（nginx.conf + .htpasswd）
├── db/init/               # 数据库初始化脚本（建表和假数据）
├── scripts/              # 演示与验收脚本（注入重放、连库取证、日志检测、审计采集器、FIM、告警、一键验收）
├── detection/sigma/      # Sigma 检测规则（7 条，可直接导入 SIEM）
├── tests/                # 检测规则的回归测试（不依赖环境）
├── state/                # 文件完整性基线（FIM 用，放在宿主机上）
└── docs/                  # 验收记录、演练报告
    ├── 00-overview.md      #   全链路复盘（先看这个）
    ├── interview-qa.md     #   面试问答（21 问）
    ├── resume-and-demo.md  #   简历条目 + 演示脚本
    ├── step1-acceptance.md
    ├── step2-login.md
    ├── step2-search.md
    ├── step2-login-fixed.md
    ├── step2c-tools.md
    ├── step3-lateral.md
    ├── step4-blue-team.md
    ├── step5-detection-eng.md
    ├── step6-network-baseline.md
    ├── public/            # 对外说明版（不含 payload）
    ├── reports/           # 自动生成的事件时间线（含 payload，不公开）
    └── evidence/          # 重建容器前保存的原始日志
```

## 注意

漏洞版代码（`login.php`、`search.php`）不要传到公开仓库，只传修复版和说明。
