<?php
// 第二步：动态口令校验。密码对了还不算登录成功，要再输一次手机上的 6 位码。
declare(strict_types=1);

session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

require __DIR__ . '/config.php';
require __DIR__ . '/totp.php';

// 没有第一步的结果就别进来（防止跳过密码直接调这个页面）
if (empty($_SESSION['pending_user'])) {
    header('Location: /login.fixed.php');
    exit;
}

$pending = $_SESSION['pending_user'];
$error   = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code   = trim((string) ($_POST['code'] ?? ''));
    $tries  = (int) ($_SESSION['mfa_tries'] ?? 0) + 1;
    $_SESSION['mfa_tries'] = $tries;

    try {
        if ($tries > 5) {
            // 连错太多次：把整个会话作废，回到登录页重新来
            session_destroy();
            header('Location: /login.fixed.php');
            exit;
        }

        $stmt = db()->prepare('SELECT totp_secret FROM users WHERE id = ? LIMIT 1');
        $stmt->execute([(int) $pending['id']]);
        $secret = (string) ($stmt->fetchColumn() ?: '');

        if ($secret !== '' && totp_check($secret, $code)) {
            // 两步都过了，才真正建立登录态
            session_regenerate_id(true);
            $_SESSION['user'] = $pending;
            unset($_SESSION['pending_user'], $_SESSION['mfa_tries']);

            $ins = db()->prepare('INSERT INTO login_attempts (username, ip, success) VALUES (?, ?, 1)');
            $ins->execute([$pending['username'], (string) ($_SERVER['REMOTE_ADDR'] ?? '')]);

            header('Location: /index.php');
            exit;
        }

        $error = '动态码不对';
        error_log('mfa.failed user=' . $pending['username']);
    } catch (PDOException $e) {
        // 同样不把数据库报错回显给用户
        error_log('mfa.db_error: ' . $e->getMessage());
        $error = '系统忙，请稍后再试';
    }
}
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>两步验证 · 企业订单系统</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<main class="home">
  <h1>两步验证 <span class="badge fixed">修复版</span></h1>
  <p>密码已经通过。请输入手机验证器上显示的 6 位数字。</p>

  <?php if ($error !== ''): ?>
    <p class="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>

  <form method="post" action="/mfa.php" class="search">
    <input name="code" type="text" inputmode="numeric" maxlength="6" placeholder="6 位数字" required autofocus>
    <button type="submit">验 证</button>
  </form>

  <p class="foot">账号：<?= htmlspecialchars((string) $pending['username'], ENT_QUOTES, 'UTF-8') ?> · 连错 5 次会退回登录页</p>
</main>
</body>
</html>
