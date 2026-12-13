# 第二步（补）：修复版登录页

日期：2026-12-13

## 做了什么

- 新增 `web/src/login.fixed.php`：功能和 `login.php` 一样，把漏洞版埋的 5 个问题逐个修掉，另外顺带修了口令明文存储。
- `users` 表加了 `password_hash` 列（bcrypt 哈希）；新增 `login_attempts` 表，既做失败次数限制，也是应用层的登录审计。
- `index.php` 加了入口，页面上用绿色角标区分修复版。
- 对照测试脚本：`scripts/step2b-test-login.sh`，从攻击机把漏洞版的 6 种打法全部打到修复版上。

## 九个修复点

| # | 漏洞版的问题 | 修复版怎么改 | 为什么这么写 |
|---|---|---|---|
| 1 | SQL 注入：用户名直接拼进 SQL | `prepare()` + `?` 占位符 | SQL 结构写死，输入只当数据。单引号、`--` 都不再是语法 |
| 2 | 会话固定：登录后不换 session id | `session_regenerate_id(true)`，cookie 加 HttpOnly / SameSite | 攻击者预先固定下来的 id 在登录那一刻作废；HttpOnly 挡 XSS 偷 cookie，SameSite 挡跨站请求带上 cookie |
| 3 | 报错回显：把 PDO 报错显示给用户 | `try/catch` → `error_log()` + 一句通用提示 | 报错里带着表名、字段名、SQL 片段，等于送一份数据库结构图 |
| 4 | 没有 CSRF 令牌 | `random_bytes(32)` 令牌 + `hash_equals()` 校验 | `hash_equals` 是定长时间比较，避免逐字节比较时泄露令牌内容 |
| 5 | 没有失败次数限制 | `login_attempts` 表 + 5 分钟 5 次 | 存数据库而不是 session：清掉 cookie 也绕不过；判断放在验证口令**之前**，密码猜对了也照样挡住 |
| 6 | 口令明文存（顺带修的） | bcrypt 哈希 + `password_verify()` | bcrypt 自带盐、故意算得慢，撞库成本高；账号不存在时也跑一次（`DUMMY_HASH`），抹平响应时间差 |
| 7 | 没有验证码（漏洞版没做） | 算术验证码，答案只存在 session | 挡住脚本化撞库；题目在页面上，答案不下发，每次提交后换一道 |
| 8 | 锁定只看"账号 + IP"（漏洞版没做） | 再加一条按 IP 的总失败上限：5 分钟 15 次 | 换用户名也躲不过——原来的锁定换个用户名就能继续试 |
| 9 | 没有双因素（漏洞版没做） | 高权限账号强制 TOTP：密码对了还要手机上的 6 位动态码 | 密码泄露了也进不去；TOTP 不需要发短信，用共享密钥 + 时间算出来 |

### 关键几段代码

预编译语句（修 1）：

```php
$stmt = db()->prepare('SELECT id, username, role, password_hash FROM users WHERE username = ? LIMIT 1');
$stmt->execute([$username]);
$row = $stmt->fetch();
```

换 session id（修 2）：

```php
session_regenerate_id(true);   // true = 删掉旧的 session 文件
$_SESSION['user'] = ['id' => (int)$row['id'], 'username' => $row['username'], 'role' => $row['role']];
```

CSRF 校验（修 4）：

```php
if (!hash_equals((string) $_SESSION['csrf'], $token)) {
    http_response_code(400);
    $error = '请求已过期，请刷新页面重试';
}
```

失败次数限制（修 5）：

```php
function recent_failures(PDO $pdo, string $username, string $ip): int
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM login_attempts
          WHERE username = ? AND ip = ? AND success = 0
            AND created_at > (NOW() - INTERVAL ' . FAIL_WINDOW_MINUTES . ' MINUTE)'
    );
    $stmt->execute([$username, $ip]);
    return (int) $stmt->fetchColumn();
}
```

口令校验（修 6）：

```php
$hash = (is_array($row) && $row['password_hash'] !== null) ? (string) $row['password_hash'] : DUMMY_HASH;
$ok   = password_verify($password, $hash) && is_array($row);
```

两步验证（补 3）：

```php
// 前后各留一个 30 秒周期，容忍手机和服务器的时间差；窗口最大别超过 ±1
function totp_check(string $secret, string $code, int $window = 1): bool
{
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(totp_at($secret, time() + $i * 30), $code)) {
            return true;
        }
    }
    return false;
}
```

算法用 RFC 6238 的标准实现（base32 密钥 + HMAC-SHA1 + 动态截断），
用附录 B 的测试向量交叉验证过：PHP 和 Python 两边算出来都是 `94287082` / `07081804` / `89005924`，和标准答案一致。

## 实测对照

跑 `scripts/step2b-test-login.sh`（从攻击机 10.10.10.10 发起）：

| 打法 | 漏洞版 | 修复版 |
|---|---|---|
| 正常登录 admin / admin123 | 302 | 302，会话 id 从 `693bbe35…` 变成 `f228ec54…` |
| `admin' -- ` 注入绕过 | 302，免密登录成 admin | 200「用户名或密码错误」 |
| `' UNION SELECT 99,'hacker','admin' -- ` | 登录成 hacker | 200「用户名或密码错误」 |
| 单引号 `'` 触发报错 | 页面回显 SQL 报错（表名、字段名） | 页面里 0 处 `SQL` 字样，只写日志 |
| 不带令牌直接 POST | 能登录成功 | 400「请求已过期，请刷新页面重试」 |
| 同一账号连错 6 次 | 一直能试 | 第 6 次 429「失败次数过多，请 5 分钟后再试」 |
| 验证码填错 | 没有验证码 | 200「验证码不对，请重新输入」 |
| 换用户名继续试（同一 IP） | 一直能试 | 第 7 个用户名起 429「这个 IP 失败次数过多」 |
| admin 只输密码 | 直接登录 | 302 跳到 `/mfa.php`，此时首页仍是未登录 |
| 动态码填错 | — | 200「动态码不对」 |
| 动态码填对 | — | 302 `/index.php`，身份 admin |
| zhangsan（没配动态码） | — | 密码对了直接 302 `/index.php` |

原始输出（节选）：

```
=== 1. 正常登录（admin / admin123）===
  只输密码：302 http://10.10.10.20/mfa.php
  动态码 674647 提交后：302 http://10.10.10.20/index.php
  最终登录返回：302（302=成功）
  会话 id：6277f6e698606aae7174d1743d64db5a
        -> d37e0b557f1e022731bee09bc5c00852
  会话 id 已更换（会话固定已修）
  登录后身份：admin

=== 2. 注入绕过：admin' -- （漏洞版能免密登录）===
  修复版结果：用户名或密码错误
  漏洞版同样打法：302（302=被绕过了，对照用）

=== 5. 不带 CSRF 令牌直接 POST（模拟跨站伪造）===
  返回：400（400=拒绝）
  页面提示：请求已过期，请刷新页面重试

=== 6. 失败次数限制：同一账号连错 6 次 ===
  第 1 次：HTTP 200  用户名或密码错误
  ...
  第 5 次：HTTP 200  用户名或密码错误
  第 6 次：HTTP 429  失败次数过多，请 5 分钟后再试

=== 7. 验证码填错 ===
  页面提示：验证码不对，请重新输入

=== 8. 按 IP 限速：换用户名继续试 ===
  第 7 次换用户名后：HTTP 429  这个 IP 失败次数过多，请 5 分钟后再试
```

## 两个副产品

### 1. `login_attempts` 表就是应用层的登录审计

每次尝试都记一条：账号、来源 IP、成功与否、时间。攻击者输入了什么，表里就是什么：

```
id  username                                 len  ip           success
1   admin                                    5    10.10.10.10  1
2   admin' --                                9    10.10.10.10  0
3   ' UNION SELECT 99,'hacker','admin' --    37   10.10.10.10  0
4   '                                        1    10.10.10.10  0
5   locktest                                 8    10.10.10.10  0
```

这正是 web 访问日志看不到的东西——Apache 只记请求行，不记 POST body。
换句话说：**日志里看不到的注入 payload，应用自己记下来了。**

### 2. `error_log()` 会自动进日志中心

web 容器配了 syslog driver，PHP 的 `error_log` 写到标准错误，直接进日志中心：

```
2026-12-13T18:14:22+08:00 xbw123 web[311] [Sun Dec 13 10:14:22.729617 2026] [php:notice] [pid 21:tid 21] [client 10.10.10.10:60094] login.fixed locked user=locktest ip=10.10.10.10
2026-12-13T18:14:22+08:00 xbw123 web[311] 10.10.10.10 - - [13/Dec/2026:10:14:22 +0000] "POST /login.fixed.php HTTP/1.1" 429 1909 "-" "curl/8.14.1"
```

这正好补上第四步"改进建议"里的第 4 条（登录接口没有应用层审计）。

## 踩的坑

1. **超长用户名能绕过失败次数限制**。一开始没截断用户名，200 字符的输入让
   `INSERT INTO login_attempts` 报 `Data too long`，异常被外层 `catch` 吃掉，
   失败次数一次都没记上——连错 7 次也没锁。修法是 `mb_substr($username, 0, 64, 'UTF-8')`，
   修完实测第 6 次就 429 了。
   这个坑很典型：**安全控制被异常吞掉了，比"压根没做"更危险**，因为看日志好像一切正常。
2. **`session_set_cookie_params()` 必须在 `session_start()` 之前调用**，顺序反了不生效。
3. **CSRF 令牌要在登录成功后重新生成**，否则旧令牌可以继续用。
4. **`password_verify()` 对 NULL 哈希返回 false**，但用户不存在时也要跑一次，否则响应快慢会泄露账号是否存在。
5. **`totp_secret` 一开始只写在 `ALTER TABLE` 里，没进初始化脚本**。从零 `down -v` 重建后这列就没了，
   两步验证直接报错。是"从零重建"这个测试抓出来的——平时改数据库习惯用 ALTER，很容易忘了同步 init SQL。

## 局限

- 验证码是算术题，脚本能解——真实的图形/行为验证码要接第三方（如 reCAPTCHA）。
- 限速按账号 + IP，换 IP 仍能绕过；反过来，同一 NAT 出口的正常用户也可能被误伤。
- 两步验证只给 admin 配了；真实系统要按角色强制，并且给用户恢复码（手机丢了怎么办）。
- `/mfa.php` 没有独立的 CSRF 令牌，靠第一步建立的会话，严格来说还要补。
- `login_attempts` 会一直涨，需要定期归档（和 `mysql.general_log` 是同一个问题）。
- 只修了登录页；订单查询页的修复版见 `docs/step2-search.md`。
- 没做密码强度校验、没有找回密码流程。

## 用到的脚本

| 文件 | 作用 |
|---|---|
| `scripts/step2b-test-login.sh` | 从攻击机对修复版登录页跑 6 项对照测试（正常登录、注入绕过、UNION、报错回显、CSRF、失败锁定） |
