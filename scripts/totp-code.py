#!/usr/bin/env python3
# 手机验证器模拟器：按 TOTP（RFC 6238）算出当前 6 位动态码
# 用法：python3 totp-code.py [base32密钥]
import base64, hashlib, hmac, struct, sys, time

secret = sys.argv[1] if len(sys.argv) > 1 else 'JBSWY3DPEHPK3PXP'
digits = 6
period = 30

key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
counter = int(time.time()) // period
digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
offset = digest[19] & 0x0F
code = (struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
print(str(code).zfill(digits))
