<?php
// 实验靶场：边界 Web 服务器首页
session_start();
$user = $_SESSION['user'] ?? null;
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>企业订单系统</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<main class="home">
  <h1>企业订单系统</h1>
  <p>这是自建攻防演练环境的边界 Web 服务器。</p>

  <?php if ($user): ?>
    <p class="who">已登录：<strong><?= htmlspecialchars($user['username'], ENT_QUOTES, 'UTF-8') ?></strong>
      （角色：<?= htmlspecialchars($user['role'], ENT_QUOTES, 'UTF-8') ?>）
      <a href="/logout.php">退出登录</a></p>
  <?php else: ?>
    <p class="who">当前未登录。</p>
  <?php endif; ?>

  <ul>
    <li><a href="/login.php">登录</a>（漏洞版）</li>
    <li><a href="/login.fixed.php">登录</a>（修复版）</li>
    <li><a href="/search.php">订单查询</a>（漏洞版）</li>
    <li><a href="/search.fixed.php">订单查询</a>（修复版）</li>
    <li><a href="/tools.php">网络诊断</a>（漏洞版，命令注入）</li>
    <li><a href="/tools.fixed.php">网络诊断</a>（修复版）</li>
  </ul>
</main>
</body>
</html>
