<?php
// TOTP（基于时间的一次性口令，RFC 6238）：和服务端共享一个密钥，
// 每 30 秒算出一个 6 位数字。手机上的验证器 App 和我们用的是同一套算法。
declare(strict_types=1);

/** base32 解码：手机验证器给的密钥都是 base32（A-Z 和 2-7） */
function base32_decode(string $b32): string
{
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $c) {
        $v = strpos($chars, $c);
        if ($v === false) {
            continue;
        }
        // 每个 base32 字符 5 位
        $bits .= str_pad(decbin($v), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $out .= chr((int) bindec($byte));
        }
    }
    return $out;
}

/** 算出某个时间点对应的 6 位动态码 */
function totp_at(string $secret, int $timestamp, int $digits = 6, int $period = 30): string
{
    $counter = intdiv($timestamp, $period);
    // 计数器是 8 字节大端整数：pack('N', 0) 高 4 字节 + pack('N', $counter) 低 4 字节
    $bin  = pack('N', 0) . pack('N', $counter);
    $hash = hash_hmac('sha1', $bin, base32_decode($secret), true);
    // 动态截断（RFC 4226 定义的算法）：用哈希最后一位的低 4 位当偏移量
    $offset = ord($hash[19]) & 0x0f;
    $code = ((ord($hash[$offset]) & 0x7f) << 24)
          | (ord($hash[$offset + 1]) << 16)
          | (ord($hash[$offset + 2]) << 8)
          | ord($hash[$offset + 3]);
    return str_pad((string) ($code % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
}

/**
 * 校验动态码。窗口给前后各一个周期（±30 秒），容忍手机和服务器的时间差；
 * 窗口越大越容易被猜，一般不超过 ±1。
 */
function totp_check(string $secret, string $code, int $window = 1): bool
{
    $code = preg_replace('/\D/', '', $code);
    if (strlen((string) $code) !== 6) {
        return false;
    }
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(totp_at($secret, time() + $i * 30), (string) $code)) {
            return true;
        }
    }
    return false;
}
