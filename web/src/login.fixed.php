<?php
// 【修复版】登录页：功能一样，把漏洞版埋的 5 个问题逐个修掉
// 每个修复点都标了对应的漏洞编号，方便和 login.php 对照着看。
declare(strict_types=1);

// 【修 2 的配套：会话固定】先声明 cookie 属性再开 session：
// HttpOnly 让 JS 读不到 cookie（挡住 XSS 偷 session）；
// SameSite=Lax 让跨站表单提交不带 cookie（和 CSRF 令牌是两道防线）。
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

require __DIR__ . '/config.php';
require __DIR__ . '/totp.php';

// 【修 5：失败次数限制】同一账号 + 同一 IP，在多少分钟内允许失败几次
const MAX_FAILS_PER_WINDOW = 5;
// 【补 1：按 IP 限速】换用户名也躲不过：同一 IP 5 分钟内失败超过这个数就整段挡住
const MAX_FAILS_PER_IP     = 15;
const FAIL_WINDOW_MINUTES  = 5;

// 账号不存在时也要跑一次 password_verify，让响应耗时接近，
// 避免攻击者通过"快=账号不存在"来判断哪些账号有效
const DUMMY_HASH = '$2y$10$yE.TqTB4oAqZdS88E10yguAqIRnOmTTYKYUfFbNflXELMAaPfHeTa';

$error = '';

// 【修 4：CSRF 令牌】每次进页面生成一个随机串放进 session，再塞进表单隐藏字段
if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

// 【补 2：验证码】简单的算术题。答案只存在 session 里，页面上只显示题目。
// 每次提交后都换一道，避免重放同一个答案。
function new_captcha(): void
{
    $a = random_int(1, 9);
    $b = random_int(1, 9);
    $_SESSION['captcha_q'] = $a . ' + ' . $b;
    $_SESSION['captcha_a'] = (string) ($a + $b);
}
if (empty($_SESSION['captcha_a'])) {
    new_captcha();
}

/** 最近 N 分钟内，这个账号 + IP 失败了几次 */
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

/** 最近 N 分钟内这个 IP 一共失败了几次（不管用哪个用户名） */
function recent_failures_ip(PDO $pdo, string $ip): int
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM login_attempts
          WHERE ip = ? AND success = 0
            AND created_at > (NOW() - INTERVAL ' . FAIL_WINDOW_MINUTES . ' MINUTE)'
    );
    $stmt->execute([$ip]);
    return (int) $stmt->fetchColumn();
}

/** 记一条登录尝试（成功也记，等于应用层的登录审计） */
function record_attempt(PDO $pdo, string $username, string $ip, bool $ok): void
{
    $stmt = $pdo->prepare('INSERT INTO login_attempts (username, ip, success) VALUES (?, ?, ?)');
    $stmt->execute([$username, $ip, $ok ? 1 : 0]);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 用户名先截断到 64 字符：login_attempts.username 是 VARCHAR(64)。
    // 不截断的话，超长输入会让"记录这次失败"插入失败，异常被下面的 catch 吃掉，
    // 失败次数就永远记不上——锁定形同虚设（这是实测出来的，200 字符的用户名连错 7 次也没锁）
    $username = mb_substr(trim((string) ($_POST['username'] ?? '')), 0, 64, 'UTF-8');
    $password = (string) ($_POST['password'] ?? '');
    $token    = (string) ($_POST['csrf'] ?? '');
    $captcha  = trim((string) ($_POST['captcha'] ?? ''));
    $ip       = (string) ($_SERVER['REMOTE_ADDR'] ?? '');

    try {
        if (!hash_equals((string) $_SESSION['csrf'], $token)) {
            // 令牌对不上：可能是跨站伪造，也可能页面放太久。不告诉对方具体原因
            http_response_code(400);
            $error = '请求已过期，请刷新页面重试';
            error_log("login.fixed csrf_failed ip=$ip");
        } elseif (!hash_equals((string) $_SESSION['captcha_a'], $captcha)) {
            // 【补 2】验证码错了也按一次失败记，否则可以拿注入/撞库的请求刷验证码
            record_attempt(db(), $username, $ip, false);
            $error = '验证码不对，请重新输入';
            error_log("login.fixed captcha_failed ip=$ip");
            new_captcha();
        } elseif ($username === '' || $password === '') {
            $error = '请填写用户名和密码';
            new_captcha();
        } elseif (recent_failures_ip(db(), $ip) >= MAX_FAILS_PER_IP) {
            // 【补 1】按 IP 限速：攻击者换用户名也照样被挡住
            http_response_code(429);
            $error = '这个 IP 失败次数过多，请 ' . FAIL_WINDOW_MINUTES . ' 分钟后再试';
            error_log("login.fixed ip_locked ip=$ip");
            new_captcha();
        } elseif (recent_failures(db(), $username, $ip) >= MAX_FAILS_PER_WINDOW) {
            // 【修 5】超过阈值就锁一段时间。判断放在验证口令之前，
            // 这样即使这次密码猜对了也会被挡住
            http_response_code(429);
            $error = '失败次数过多，请 ' . FAIL_WINDOW_MINUTES . ' 分钟后再试';
            error_log("login.fixed locked user=$username ip=$ip");
            new_captcha();
        } else {
            // 【修 1：SQL 注入】SQL 结构用占位符写死，用户名只作为"数据"传进去，
            // 单引号、注释符都只是普通字符，改不了 SQL 的意思
            $stmt = db()->prepare('SELECT id, username, role, password_hash, totp_secret FROM users WHERE username = ? LIMIT 1');
            $stmt->execute([$username]);
            $row = $stmt->fetch();

            // 【修 6：口令不存明文】库里存 bcrypt 哈希，用 password_verify 比对
            $hash = (is_array($row) && $row['password_hash'] !== null) ? (string) $row['password_hash'] : DUMMY_HASH;
            $ok   = password_verify($password, $hash) && is_array($row);

            // 失败立刻记；成功要等两步验证都过了再记，避免一次登录留下两条成功记录
            if (!$ok) {
                record_attempt(db(), $username, $ip, false);
            }

            if ($ok) {
                // 【补 3：两步验证】这个账号配了动态口令的话，先不发登录态，转入第二步；
                // 密码对了但没有手机上的动态码，一样进不去
                if (!empty($row['totp_secret'])) {
                    $_SESSION['pending_user'] = [
                        'id'       => (int) $row['id'],
                        'username' => $row['username'],
                        'role'     => $row['role'],
                    ];
                    $_SESSION['mfa_tries'] = 0;
                    session_regenerate_id(true);
                    new_captcha();
                    header('Location: /mfa.php');
                    exit;
                }

                record_attempt(db(), $username, $ip, true);

                // 【修 2：会话固定】登录成功后立刻换一个新的 session id，旧的作废；
                // 攻击者事先固定下来的那个 id 就失效了
                session_regenerate_id(true);
                // 只放必要字段，不把密码、哈希带进 session
                $_SESSION['user'] = [
                    'id'       => (int) $row['id'],
                    'username' => $row['username'],
                    'role'     => $row['role'],
                ];
                // 令牌和验证码也跟着换，防止被复用
                $_SESSION['csrf'] = bin2hex(random_bytes(32));
                new_captcha();
                header('Location: /index.php');
                exit;
            }

            $error = '用户名或密码错误';
            error_log("login.fixed fail user=$username ip=$ip");
            new_captcha();
        }
    } catch (PDOException $e) {
        // 【修 3：报错回显】详细错误只写日志（会经 syslog 送到日志中心），页面只给一句通用提示
        error_log('login.fixed db_error: ' . $e->getMessage());
        $error = '系统忙，请稍后再试';
        new_captcha();
    }
}
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>登录（修复版） · 企业订单系统</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<main class="card">
  <section class="mascot">
    <img class="mascot-img" src="/assets/mascot.png" alt="看板娘">
    <h1>欢迎回来</h1>
    <p class="slogan">今天也要守护好订单数据哟 ♪</p>
    <ul class="tags">
      <li>订单管理</li>
      <li>内部报表</li>
      <li>权限分级</li>
    </ul>
  </section>

  <section class="form">
    <h2>登录企业订单系统 <span class="badge fixed">修复版</span></h2>

    <?php if ($error !== ''): ?>
      <p class="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
    <?php endif; ?>

    <form method="post" action="/login.fixed.php" autocomplete="off">
      <!-- 【修 4：CSRF】隐藏字段带令牌，服务端用 hash_equals 校验 -->
      <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf'], ENT_QUOTES, 'UTF-8') ?>">

      <label for="username">用户名</label>
      <input id="username" name="username" type="text" placeholder="请输入用户名" maxlength="64" required>

      <label for="password">密码</label>
      <input id="password" name="password" type="password" placeholder="请输入密码" required>

      <!-- 【补 2：验证码】题目由服务端生成，答案只在 session 里 -->
      <label for="captcha">验证码：<?= htmlspecialchars($_SESSION['captcha_q'], ENT_QUOTES, 'UTF-8') ?> = ?</label>
      <input id="captcha" name="captcha" type="text" inputmode="numeric" placeholder="填计算结果" required>

      <button type="submit">登 录</button>
    </form>

    <p class="hint">测试账号：admin / admin123</p>
    <p class="foot">自建攻防演练环境，只监听 127.0.0.1 · <a href="/login.php">看漏洞版</a></p>
  </section>
</main>
</body>
</html>
