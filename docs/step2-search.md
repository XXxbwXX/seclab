# 第二步（下）：订单查询页（漏洞版 vs 修复版）

日期：2026-12-13

## 做了什么

- 新增 `web/src/search.php`：漏洞版订单查询
- 新增 `web/src/search.fixed.php`：修复版，功能一样，问题逐个修掉
- `web/src/index.php` 加了两个入口，页面上用红色/绿色角标区分版本
- `web/src/assets/style.css` 加了订单查询页的样式（卡片、搜索框、表格、角标）

两个页面都要求先登录，没登录会 302 跳回 `login.php`。

## 漏洞版埋的 4 个问题

| # | 问题 | 位置 | 后果 |
|---|---|---|---|
| 1 | SQL 注入 | 搜索词直接拼进 SQL | 用 UNION 把别的表的内容查出来 |
| 2 | 越权 | 查询条件没有"只查自己的订单" | 任何人登录后都能看到所有人的订单 |
| 3 | 报错回显 | `catch` 里把数据库报错显示给用户 | 泄露表名、字段名 |
| 4 | LIKE 通配符没转义 | `LIKE '%$q%'` 里的 `%`、`_` 会生效 | 输入 `%` 就能匹配全部订单 |

## 修复版怎么改的

### 1. 预编译语句（修 SQL 注入）

漏洞版：

```php
$sql = "SELECT id, user_id, product, amount FROM orders WHERE product LIKE '%$q%'";
$rows = db()->query($sql)->fetchAll();
```

修复版：

```php
$stmt = db()->prepare(
    "SELECT id, user_id, product, amount FROM orders
     WHERE user_id = :uid AND product LIKE :kw ESCAPE '\\\\'
     ORDER BY id LIMIT 50"
);
$stmt->execute([':uid' => (int)$me['id'], ':kw' => $kw]);
$rows = $stmt->fetchAll();
```

区别：SQL 的结构用占位符写死，用户输入作为"数据"单独传进去。
搜索词里的单引号只会被当成普通字符，不再能改变 SQL 的含义。

### 2. 加归属条件（修越权）

`WHERE user_id = :uid`，`:uid` 取自 `$_SESSION['user']['id']`，不是从请求里拿的。
用户没法通过改参数去查别人的订单。

### 3. 通配符转义（修 % 匹配全部）

```php
$kw = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q) . '%';
```

配合 SQL 里的 `ESCAPE '\\'`，用户输入的 `%` 和 `_` 会被当成普通字符。

### 4. 报错不外泄（修报错回显）

```php
} catch (PDOException $e) {
    error_log('search failed: ' . $e->getMessage());   // 写服务端日志
    $error = '查询失败，请稍后再试';                     // 给用户一句通用提示
}
```

### 5. 顺带加的两处

- `ORDER BY id LIMIT 50`：结果有上限，避免一次查出海量数据
- `trim()` 去掉搜索词首尾空格

## 实测对比（同一套 payload 打两边）

测试都在攻击机容器内执行。表格里的"单元格"是页面表格里实际显示出来的内容。

### 会话 A：用注入绕过登录，冒充 admin（admin 名下没有订单）

| 搜索词 | 漏洞版 `search.php` | 修复版 `search.fixed.php` |
|---|---|---|
| `电脑` | 查出 办公电脑 5999.00 | 无结果（admin 名下没有订单） |
| `%` | 两张订单全出来了 | 无结果 |
| `' UNION SELECT 1,1,note,0 FROM secrets -- ` | **泄露机密**：实验用机密：数据库管理员口令为 labroot | 无结果 |
| `'` | **回显 SQL 报错**：SQLSTATE[42000] ... near '%'' at line 1 | 无结果、无报错 |

### 会话 B：zhangsan 正常登录（id=2，只拥有订单 1 办公电脑）

| 搜索词 | 漏洞版 | 修复版 |
|---|---|---|
| `电脑`（自己的） | 订单 1 办公电脑 5999.00 | 订单 1 办公电脑 5999.00 |
| `显示器`（lisi 的） | **越权泄露**：订单 2 显示器 1299.00 | 无结果 |

关键点：修复版没有把正常功能修坏——搜自己的订单照样查得到，只是不再能看到别人的。

### 未登录访问

两个页面都返回 302，跳到 `/login.php`。

## 串起来的攻击链（红队视角）

1. 登录页 SQL 注入 → 免密冒充 admin
2. 订单查询页 SQL 注入 → 用 UNION 读出 `secrets` 表里的数据库管理员口令 `labroot`
3. 拿着口令从 web 机器连内网数据库（10.10.20.50）→ 这是第三步"横向移动"的入口

## 还没修的（留给后面）

- `users` 表口令明文存储
- `config.php` 用 `root` 直连数据库（违反最小权限）
- 登录页本身的 5 个问题（修复版登录页还没写）

## 外观检查（浏览器实测）

2026-12-13 在内置浏览器里登录后截图确认：两个页面版式一致，右上角角标红色=漏洞版、绿色=修复版，
搜索框、渐变按钮、表格、底部链接都正常显示。

| 页面 | 操作 | 看到的结果 |
|---|---|---|
| `search.php` | 搜 `%` | 表格两行：办公电脑、显示器（越权） |
| `search.fixed.php` | 搜 `电脑` | 表格一行：办公电脑（自己的） |
| `search.fixed.php` | 搜 `' UNION SELECT 1,1,note,0 FROM secrets -- ` | 无表格、无报错，只显示"没有找到包含…的订单"，payload 被当成普通文本原样显示 |

登录方式：用户名填 `' UNION SELECT 2,'zhangsan','user' -- `，密码随便填——用注入绕过，没有输入真实口令。
