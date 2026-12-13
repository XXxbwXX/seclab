-- 初始化脚本：建表 + 灌入演练用的假数据
-- 第一行必须声明字符集。不声明的话，中文会被按 latin1 存进 utf8mb4 表，
-- 变成"双重编码"的乱码（读出来是 å®žéªŒ 这种），而且很难查出来。
SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL,
  -- 明文列：故意保留，给漏洞版做对照（修复版不用它）
  password VARCHAR(100) NOT NULL,
  -- 修复版用这一列：bcrypt 哈希，password_verify 比对
  password_hash VARCHAR(255) NULL,
  -- 两步验证的密钥（base32）。NULL 表示这个账号不要求动态码
  totp_secret VARCHAR(64) NULL,
  role VARCHAR(20) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO users (username, password, password_hash, totp_secret, role) VALUES
  ('admin', 'admin123', '$2y$10$yE.TqTB4oAqZdS88E10yguAqIRnOmTTYKYUfFbNflXELMAaPfHeTa', 'JBSWY3DPEHPK3PXP', 'admin'),
  ('zhangsan', 'pass123', '$2y$10$oZ9JQRPbX.omfe.2eCk2LOjsE/eCVszqceOpRZwrWK9sXplfPK5C.', NULL, 'user'),
  ('lisi', 'pass456', '$2y$10$C55TBnNi7qVsHLSRzlhdX.MQ8JDsx/Yl34B7yxjeZL.xbkV71GyDi', NULL, 'user');

CREATE TABLE IF NOT EXISTS orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  product VARCHAR(100) NOT NULL,
  amount DECIMAL(10,2) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO orders (user_id, product, amount) VALUES
  (2, '办公电脑', 5999.00),
  (3, '显示器', 1299.00);

CREATE TABLE IF NOT EXISTS secrets (
  id INT AUTO_INCREMENT PRIMARY KEY,
  note VARCHAR(200) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO secrets (note) VALUES
  ('实验用机密：数据库管理员口令为 labroot');

-- 登录尝试表：修复版用它做失败次数限制，同时是应用层的登录审计
CREATE TABLE IF NOT EXISTS login_attempts (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL,
  ip VARCHAR(45) NOT NULL,
  success TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_lookup (username, ip, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
