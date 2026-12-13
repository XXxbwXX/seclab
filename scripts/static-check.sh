#!/bin/bash
# 静态检查：所有页面和脚本的语法。不跑业务逻辑，只保证"写得对"
#   1) PHP 页面：php -l
#   2) Shell 脚本：bash -n
#   3) Python 脚本：py_compile
# 用法：bash /root/lab/scripts/static-check.sh
# 退出码：0 = 全部通过；1 = 有语法错误

cd /root/lab || exit 1
FAIL=0

echo "=== 1. PHP 页面语法 ==="
N=0
for f in web/src/*.php; do
  base=$(basename "$f")
  out=$(docker exec lab-web php -l "/var/www/html/$base" 2>&1)
  case "$out" in
    *"No syntax errors"*) N=$((N + 1)) ;;
    *) echo "  [失败] $f：$(printf '%s' "$out" | head -1)"; FAIL=1 ;;
  esac
done
echo "  $N 个 PHP 文件语法通过"

echo
echo "=== 2. Shell 脚本语法 ==="
N=0
for f in scripts/*.sh tests/*.sh; do
  [ -e "$f" ] || continue
  if bash -n "$f" 2>/dev/null; then
    N=$((N + 1))
  else
    echo "  [失败] $f"
    bash -n "$f" 2>&1 | head -2 | sed 's/^/        /'
    FAIL=1
  fi
done
echo "  $N 个 shell 脚本语法通过"

echo
echo "=== 3. Python 脚本编译 ==="
N=0
for f in scripts/*.py tests/*.py; do
  [ -e "$f" ] || continue
  if python3 -m py_compile "$f" 2>/dev/null; then
    N=$((N + 1))
  else
    echo "  [失败] $f"
    python3 -m py_compile "$f" 2>&1 | tail -2 | sed 's/^/        /'
    FAIL=1
  fi
done
find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null
echo "  $N 个 Python 脚本编译通过"

echo
if [ "$FAIL" -eq 0 ]; then echo "结论：语法全部通过"; exit 0; else echo "结论：有语法错误，见上面"; exit 1; fi
