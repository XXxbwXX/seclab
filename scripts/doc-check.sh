#!/bin/bash
# 文档自检：防止文档里的数字和路径跟实际跑偏
#   1) 所有文档里声明的验收项数必须一致，且等于实际项数
#   2) 文档里引用的 docs/*.md、scripts/* 必须真实存在
# 用法：bash /root/lab/scripts/doc-check.sh [实际验收项数]
# 退出码：0 = 一致；1 = 有不一致

cd /root/lab || exit 1
EXPECT="${1:-}"
FAIL=0

echo "=== 1. 验收项数是否一致 ==="
NUMS=$(grep -rhoE '通过 [0-9]+ 项|[0-9]+ 项检查|扩到 [0-9]+ 项|一键验收 [0-9]+ 项|[0-9]+ 项全通过' \
        README.md docs/*.md docs/public/*.md 2>/dev/null | grep -oE '[0-9]+' | sort -u)
COUNT=$(printf '%s\n' "$NUMS" | grep -c . || true)
if [ "$COUNT" -eq 1 ]; then
  echo "  文档里统一写的是 $(printf '%s' "$NUMS") 项"
elif [ "$COUNT" -eq 0 ]; then
  echo "  [提示] 文档里没找到项数声明"
else
  echo "  [失败] 文档里的项数互相打架：$(printf '%s ' $NUMS)"
  grep -rn '通过 \|项检查\|扩到 \|一键验收 ' README.md docs/*.md docs/public/*.md 2>/dev/null | grep -E '[0-9]+ 项' | sed 's/^/        /' | head -8
  FAIL=1
fi

if [ -n "$EXPECT" ]; then
  if [ "$COUNT" -eq 1 ] && [ "$(printf '%s' "$NUMS")" != "$EXPECT" ]; then
    echo "  [失败] 文档写 $(printf '%s' "$NUMS") 项，实际跑出来 $EXPECT 项"
    FAIL=1
  elif [ "$COUNT" -eq 1 ]; then
    echo "  文档与实测一致（$EXPECT 项）"
  fi
fi

echo
echo "=== 2. 文档里引用的文件是否都存在 ==="
MISSING=0
for ref in $(grep -rhoE '`(docs|scripts|tests|detection)/[A-Za-z0-9_./-]+`' README.md docs/*.md docs/public/*.md 2>/dev/null | tr -d '`' | sort -u); do
  case "$ref" in *'*'*) continue ;; esac
  if [ -e "$ref" ]; then
    :
  else
    echo "  [缺失] $ref（文档里提到，但文件不存在）"
    MISSING=$((MISSING + 1))
    FAIL=1
  fi
done
if [ "$MISSING" -eq 0 ]; then
  echo "  引用的文件都存在"
fi

echo
echo "=== 3. 结论 ==="
if [ "$FAIL" -eq 0 ]; then echo "  文档一致"; exit 0; else echo "  文档有不一致，见上面"; exit 1; fi
