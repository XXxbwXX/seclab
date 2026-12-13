<?php
// 退出登录：清掉会话
session_start();
session_destroy();
header('Location: /login.php');
