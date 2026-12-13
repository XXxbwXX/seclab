#!/bin/bash
# 告警投递：把检测脚本的命中项和文件完整性变化推出去
#
# 用法：
#   WEBHOOK_URL=http://10.10.10.10:9000/hook bash /root/lab/scripts/alert.sh
#   bash /root/lab/scripts/alert.sh        # 不配 URL：只打印 + 落本地
#
# 本地留档：/root/lab/log/state/alerts.jsonl（一行一条 JSON，方便后续接采集）

ALERT_LOG=/root/lab/log/state/alerts.jsonl
WEBHOOK_URL="${WEBHOOK_URL:-}"
mkdir -p "$(dirname "$ALERT_LOG")" 2>/dev/null || mkdir -p /root/lab/log/state

TS=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

# 1) 跑检测脚本，提取每条规则的命中数
DETECT=$(bash /root/lab/scripts/step4-detect.sh 2>&1)
HITS=$(printf '%s\n' "$DETECT" | tr -d '\r' | awk '
  /^----- R[0-9]+ / { rule = $2 }
  /命中行数/ { n = $0; gsub(/[^0-9]/, "", n); if (n + 0 > 0) printf "%s:%s ", rule, n }
')
HITS=$(printf '%s' "$HITS" | sed 's/ *$//')

# 2) 跑文件完整性检查
FIM=$(bash /root/lab/scripts/fim-check.sh 2>&1)
FIM_RC=$?
if [ "$FIM_RC" -eq 0 ]; then FIM_STATE="ok"; else FIM_STATE="changed"; fi
FIM_DETAIL=$(printf '%s\n' "$FIM" | grep -E '新增:|消失:|有变化' | head -3 | tr '\n' ';' | sed 's/  */ /g')

# 3) 转义成 JSON（没有 jq，就手动转义引号和反斜杠）
json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r' | sed 's/  */ /g'
}


# 2.5) 网络连接基线：有越权也算告警
NET=$(python3 /root/lab/scripts/net-baseline.py 2>/dev/null | tail -1 | sed 's/.*越权 \([0-9]*\) 条.*/\1/')
[ -n "$NET" ] || NET="?"

PAYLOAD=$(printf '{"time":"%s","fim":"%s","fim_detail":"%s","net":"%s","hits":"%s"}' \
  "$TS" "$FIM_STATE" "$(json_escape "$FIM_DETAIL")" "$NET" "$(json_escape "$HITS")")

# ALERT_DRY=1：只算不推，把 JSON 打到标准输出（给 alertd.sh 做聚合用）
if [ "${ALERT_DRY:-0}" = "1" ]; then
  printf '%s\n' "$PAYLOAD"
  exit 0
fi

echo "=== 告警内容 ==="
echo "  $PAYLOAD"

# 4) 投递
if [ -n "$WEBHOOK_URL" ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    -H 'Content-Type: application/json' -d "$PAYLOAD" "$WEBHOOK_URL")
  echo "  推送 → $WEBHOOK_URL  HTTP $code"
else
  echo "  没配 WEBHOOK_URL，只做本地留档"
fi

printf '%s\n' "$PAYLOAD" >> "$ALERT_LOG"
echo "  已写入 $ALERT_LOG（共 $(grep -c . "$ALERT_LOG") 条）"

if [ "$FIM_RC" -ne 0 ]; then exit 1; fi
exit 0
