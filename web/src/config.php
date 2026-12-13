<?php
// 数据库连接参数：漏洞版和修复版共用这一份
// 注意：这里用 root 直连数据库是故意保留的另一个问题（违反最小权限），修复版会改

const DB_HOST = '10.10.20.50';
const DB_PORT = 3306;
const DB_NAME = 'corp';
const DB_USER = 'root';
// 口令不写死在代码里：优先读环境变量 DB_ROOT_PASSWORD，读不到才用演练默认值
// 公开仓库里只留这行默认值，真实部署时用环境变量覆盖
define('DB_PASS', getenv('DB_ROOT_PASSWORD') ?: 'labroot');

// 返回一个 PDO 连接对象，整个请求里只连一次
function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $dsn = 'mysql:host=' . DB_HOST . ';port=' . DB_PORT . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            // 出错时抛异常。至于异常要不要显示给用户，由调用它的页面决定
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }
    return $pdo;
}
