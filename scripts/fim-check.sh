#!/bin/bash
# 文件完整性检查（FIM）：盯住两个最容易被写文件的地方
#   web 的站点目录  —— 攻击者落 webshell 会在这里多出文件
#   db 的 mysql-files 目录 —— 拿到 FILE 权限后能往这里写文件（第三步演示过）
# 用法：bash /root/lab/scripts/fim-check.sh            # 检查
#       bash /root/lab/scripts/fim-check.sh --baseline # 重建基线

STATE=/root/lab/state
mkdir -p "$STATE"
MODE="${1:-check}"
CHANGED=0

snap() {
  # 容器名 + 目录 → 排好序的 sha256 清单
  docker exec "$1" sh -c "find $2 -type f 2>/dev/null | sort | xargs -r sha256sum 2>/dev/null"
}

check_one() {
  local name="$1" container="$2" path="$3" file="$STATE/fim-$1.sha256"
  local cur
  cur=$(snap "$container" "$path")

  if [ "$MODE" = "--baseline" ] || [ ! -f "$file" ]; then
    if [ -z "$cur" ]; then : > "$file"; else printf '%s\n' "$cur" > "$file"; fi
    echo "  [$name] 基线已建立：$(printf '%s\n' "$cur" | grep -c .) 个文件（$path）"
    return
  fi

  if [ "$cur" = "$(cat "$file")" ]; then
    echo "  [$name] 无变化（$(printf '%s\n' "$cur" | grep -c .) 个文件）"
  else
    CHANGED=1
    echo "  [$name] !!! 有变化（$path）"
    printf '%s\n' "$cur" > "$STATE/.fim-current.tmp"
    # 新增的文件在 current 里有、baseline 里没有
    added=$(grep -v -F -x -f "$file" "$STATE/.fim-current.tmp" 2>/dev/null)
    # 删掉的文件在 baseline 里有、current 里没有
    removed=$(grep -v -F -x -f "$STATE/.fim-current.tmp" "$file" 2>/dev/null)
    [ -n "$added" ] && printf '%s\n' "$added" | sed 's/^/      新增: /'
    [ -n "$removed" ] && printf '%s\n' "$removed" | sed 's/^/      消失: /'
    rm -f "$STATE/.fim-current.tmp"
    echo "      （确认无误后跑 bash $0 --baseline 重建基线）"
  fi
}

echo "=== 文件完整性检查 ==="
check_one web lab-web /var/www/html
check_one db-files lab-db /var/lib/mysql-files

if [ "$MODE" = "--baseline" ]; then
  echo "基线已更新"
elif [ "$CHANGED" = "1" ]; then
  echo "结论：发现变化，需要人工确认"
  exit 1
else
  echo "结论：一致"
fi
