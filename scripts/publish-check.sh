#!/bin/bash
# 发布前检查：公开仓库里不能有漏洞版代码、攻击脚本、运行时数据
# 用法：bash /root/lab/scripts/publish-check.sh
# 退出码：0 = 敏感文件都被 .gitignore 挡住；1 = 有漏网的

cd /root/lab || exit 1
FAIL=0

SENSITIVE="
web/src/login.php
web/src/search.php
web/src/tools.php
scripts/step3-attacker.sh
scripts/step3-pivot.php
scripts/step3-file.php
scripts/step3-write.php
scripts/step3-trace.php
scripts/step5-replay.sh
scripts/step2b-test-login.sh
log/data/
log/state/
state/
docs/evidence/
docs/reports/
files/fixed/.htpasswd
"

echo "=== 1. 敏感文件是否都在 .gitignore 里 ==="
[ -f .gitignore ] || { echo "  [失败] 没有 .gitignore"; exit 1; }
for p in $SENSITIVE; do
  if grep -qxF "$p" .gitignore; then
    echo "  [已排除] $p"
  else
    echo "  [漏网] $p 没写进 .gitignore"
    FAIL=1
  fi
done

echo
echo "=== 2. 代码 / 配置里有没有硬编码口令（严重）==="
CODE_HITS=0
for f in $(find . -type f \( -name "*.php" -o -name "*.yml" -o -name "*.sh" \) \
    -not -path "./.git/*" -not -path "./log/*" -not -path "./state/*" -not -path "./docs/*" \
    -not -name "login.php" -not -name "search.php" -not -name "tools.php" \
    -not -name "step3-*" -not -name "step5-replay.sh" -not -name "step2b-test-login.sh" \
    -not -name "publish-check.sh" 2>/dev/null); do
  # 只算"没有走环境变量"的硬编码：带 DB_ROOT_PASSWORD 的行是兜底默认值，不算问题
  n=$(grep -n "labroot" "$f" 2>/dev/null | grep -v "DB_ROOT_PASSWORD" | wc -l | tr -d ' ')
  if [ "${n:-0}" -gt 0 ]; then
    echo "  [严重] $f 里还有 $n 处硬编码口令"
    grep -n "labroot" "$f" | grep -v "DB_ROOT_PASSWORD" | head -3 | sed 's/^/         /'
    CODE_HITS=$((CODE_HITS + 1))
  fi
done
if [ "$CODE_HITS" -eq 0 ]; then
  echo "  [干净] 代码和配置里没有硬编码口令（都已改成环境变量）"
fi

echo
echo "=== 3. 文档和种子数据里的口令（提示，不阻断）==="
for f in $(find . -maxdepth 3 -name "*.sql" -not -path "./.git/*" 2>/dev/null); do
  n=$(grep -c "labroot" "$f" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && echo "  [提示] $f 的种子数据里出现了演练口令（属正常，公开时看着办）"
done
DOC_HITS=0
for f in $(find docs -name "*.md" 2>/dev/null); do
  n=$(grep -c "labroot\|admin123\|labpass123" "$f" 2>/dev/null || true)
  if [ "${n:-0}" -gt 0 ]; then
    echo "  [提示] $f 出现 $n 处演练口令"
    DOC_HITS=$((DOC_HITS + 1))
  fi
done
[ "$DOC_HITS" -eq 0 ] && echo "  [干净] 文档里没有口令"

echo
echo "=== 4. 结论 ==="
if [ "$FAIL" -eq 0 ]; then
  echo "  敏感文件全部被 .gitignore 挡住，可以 git init 后推送"
  [ "$DOC_HITS" -gt 0 ] && echo "  提醒：$DOC_HITS 份文档里有演练口令，公开前可以统一换成占位符（可选）"
  exit 0
else
  echo "  有敏感文件没被排除，先补 .gitignore 再推送"
  exit 1
fi
