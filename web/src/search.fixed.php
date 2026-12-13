<?php
// 【修复版】订单查询页：和 search.php 同样的功能，四个问题逐个修掉
session_start();
require __DIR__ . '/config.php';

if (empty($_SESSION['user'])) {
    header('Location: /login.php');
    exit;
}
$me = $_SESSION['user'];

$q = trim($_GET['q'] ?? '');
$rows = [];
$error = '';

if ($q !== '') {
    // 修复 3：LIKE 的通配符要转义，否则用户输入 % 或 _ 就能匹配到全部订单
    $kw = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q) . '%';

    // 修复 1：预编译语句。SQL 结构用占位符写死，数据单独传，
    //         搜索词里的单引号只会被当成普通字符，不再能改变 SQL 的含义。
    // 修复 2：加上 user_id = :uid，只查当前登录用户自己的订单。
    $sql = "SELECT id, user_id, product, amount FROM orders
            WHERE user_id = :uid AND product LIKE :kw ESCAPE '\\\\'
            ORDER BY id LIMIT 50";

    try {
        $stmt = db()->prepare($sql);
        $stmt->execute([':uid' => (int)$me['id'], ':kw' => $kw]);
        $rows = $stmt->fetchAll();
    } catch (PDOException $e) {
        // 修复 4：报错只写服务端日志，给用户一句通用提示，不泄露表结构
        error_log('search failed: ' . $e->getMessage());
        $error = '查询失败，请稍后再试';
    }
}
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>订单查询（修复版）· 企业订单系统</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<main class="panel">
  <div class="panel-head">
    <h1>订单查询</h1>
    <span class="badge fixed">修复版</span>
  </div>

  <p class="who">当前用户：<strong><?= htmlspecialchars($me['username'], ENT_QUOTES, 'UTF-8') ?></strong>
    （角色：<?= htmlspecialchars($me['role'], ENT_QUOTES, 'UTF-8') ?>）
    <a href="/logout.php">退出登录</a></p>

  <form class="search" method="get" action="/search.fixed.php">
    <input name="q" type="text" value="<?= htmlspecialchars($q, ENT_QUOTES, 'UTF-8') ?>" placeholder="按商品名搜索，例如：电脑">
    <button type="submit">查 询</button>
  </form>

  <?php if ($error !== ''): ?>
    <p class="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php elseif ($q !== '' && !$rows): ?>
    <p class="empty">没有找到包含"<?= htmlspecialchars($q, ENT_QUOTES, 'UTF-8') ?>"的订单。</p>
  <?php endif; ?>

  <?php if ($rows): ?>
    <table>
      <thead><tr><th>订单号</th><th>下单用户</th><th>商品</th><th>金额</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): ?>
        <tr>
          <td><?= (int)$r['id'] ?></td>
          <td><?= (int)$r['user_id'] ?></td>
          <td><?= htmlspecialchars((string)$r['product'], ENT_QUOTES, 'UTF-8') ?></td>
          <td><?= htmlspecialchars((string)$r['amount'], ENT_QUOTES, 'UTF-8') ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>

  <p class="nav"><a href="/index.php">返回首页</a><a href="/search.php">看漏洞版</a></p>
</main>
</body>
</html>
