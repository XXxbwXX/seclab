<?php
// 【修复版】网络诊断：同样的功能，把命令注入修掉
session_start();
require __DIR__ . '/config.php';

if (empty($_SESSION['user'])) {
    header('Location: /login.fixed.php');
    exit;
}

$host  = trim((string) ($_GET['host'] ?? ''));
$out   = '';
$error = '';

if ($host !== '') {
    // 【修 1：白名单】只允许域名/IP 会出现的字符。
    // 正则是"只放行这些"，比"拦分号、拦管道"这类黑名单可靠——黑名单永远漏。
    if (!preg_match('/^[A-Za-z0-9.\-]+$/', $host)) {
        $error = '只支持域名或 IP（字母、数字、点、短横线）';
    } else {
        // 【修 2：转义】即使白名单被绕过，escapeshellarg 也会把整个参数包成"一个数据"，
        // 里面的分号、管道、反引号都变成普通字符，不再是命令分隔符。
        // 两道防线是叠加的：白名单挡掉异常输入，转义兜底。
        $out = shell_exec('getent hosts ' . escapeshellarg($host) . ' 2>&1');
        if ($out === null || $out === '') {
            $out = '（没有解析结果）';
        }
    }
}
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>网络诊断（修复版） · 企业订单系统</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<main class="home">
  <h1>网络诊断 <span class="badge fixed">修复版</span></h1>
  <p>输入域名或 IP，查看解析结果。</p>

  <form method="get" action="/tools.fixed.php" class="search">
    <input name="host" type="text" placeholder="例如 example.com 或 10.10.20.50"
           value="<?= htmlspecialchars($host, ENT_QUOTES, 'UTF-8') ?>" required>
    <button type="submit">诊 断</button>
  </form>

  <?php if ($error !== ''): ?>
    <p class="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>

  <?php if ($host !== '' && $error === ''): ?>
    <h2>解析结果</h2>
    <pre><?= htmlspecialchars((string) $out, ENT_QUOTES, 'UTF-8') ?></pre>
  <?php endif; ?>

  <p class="foot"><a href="/tools.php">看漏洞版</a> · <a href="/index.php">回首页</a></p>
</main>
</body>
</html>
