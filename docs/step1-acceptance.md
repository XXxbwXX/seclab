# 第一步验收记录

日期：2026-12-13
环境：Windows 11 + WSL2（Ubuntu 22.04.5，内核 6.18.58.1）+ Docker 29.1.3 + Compose 2.40.3

## 1. 容器状态

```
lab-log       Up
lab-attacker  Up
lab-web       Up   127.0.0.1:8080->80/tcp
lab-files     Up   80/tcp
lab-app       Up
lab-db        Up   3306/tcp, 33060/tcp
```

## 2. 攻击机 → web（应通）

```
$ docker exec lab-attacker curl -s -o /dev/null -w "HTTP %{http_code} size=%{size_download}" http://10.10.10.20/
HTTP 200 size=364
```

```
$ docker exec lab-attacker nmap -sT -p 22,80,443,3306 10.10.10.20
PORT     STATE  SERVICE
22/tcp   closed ssh
80/tcp   open   http
443/tcp  closed https
3306/tcp closed mysql
```

## 3. 攻击机 → 内网（应全部不通，隔离生效）

```
10.10.20.50:3306  不可连
10.10.20.40:80    不可连
10.10.20.30:8000  不可连
10.10.20.60:514   不可连
```

## 4. web → 内网（应通）

```
10.10.20.50:3306  可连
10.10.20.40:80    可连
10.10.20.30:8000  可连
10.10.20.60:514   UDP 可达（见第 6 项）
```

## 5. 攻击机工具

```
nmap    /usr/bin/nmap
curl    /usr/bin/curl
nc      /usr/bin/nc
dig     /usr/bin/dig
python3 /usr/bin/python3
```

## 6. 日志中心

```
$ docker exec lab-log sh -c 'netstat -lunp'
udp  0  0  0.0.0.0:514  0.0.0.0:*  1/rsyslogd

$ docker exec lab-web bash -c 'echo "<13>udp-test-from-web" > /dev/udp/10.10.20.60/514'
$ docker exec lab-log cat /var/log/central.log
2026-12-13T06:25:34.684943+00:00 udp-test-from-web
```

## 7. 数据库内容

```
Tables_in_corp: orders, secrets, users
users   3 条（admin/admin123、zhangsan/pass123、lisi/pass456）
orders  2 条
secrets 1 条（实验用机密：数据库管理员口令为 labroot）
```

## 8. 文件服务器

```
员工薪酬表.csv   112 B
并购方案.txt     133 B
```

## 9. Windows 侧访问

```
$ curl.exe -s -o NUL -w "HTTP %{http_code}" http://127.0.0.1:8080/
HTTP 200
```

## 结论

第一步（网络骨架 + 六台机器 + 数据就位 + 隔离生效）验收通过，
可以进入第二步：给 web 写有漏洞的登录页和订单查询页，以及对应修复版。
