#!/bin/bash
# 常驻告警（带聚合/抑制）：每隔 N 秒跑一次检查，只在"值得打扰人"的时候推送
#   - 某条规则的命中数比上一轮增加了
#   - 文件完整性有变化
#   - 距离上次推送超过心跳时间（默认 30 分钟，证明自己还活着）
# 其余情况只在本地记一行"抑制"，不发 Webhook。
#
# 用法：ALERT_EVERY=300 WEBHOOK_URL=http://... bash /root/lab/scripts/alertd.sh

EVERY="${ALERT_EVERY:-300}"
HEARTBEAT="${ALERT_HEARTBEAT:-1800}"
STATE=/root/lab/log/state
mkdir -p "$STATE"
SNAP="$STATE/last-hits.txt"
SENT="$STATE/last-sent.txt"
[ -f "$SENT" ] || echo 0 > "$SENT"

# 对比两轮命中：输出 "R15+2 R13+1 " 这种增量；没有增量就是空
delta() {
  awk -v a="$1" -v b="$2" 'BEGIN{
    na = split(a, x, " ")
    for (i = 1; i <= na; i++) { split(x[i], p, ":"); old[p[1]] = p[2] + 0 }
    nb = split(b, y, " ")
    out = ""
    for (i = 1; i <= nb; i++) {
      split(y[i], q, ":")
      d = (q[2] + 0) - old[q[1]]
      if (d > 0) out = out q[1] "+" d " "
    }
    print out
  }'
}

echo "alertd 启动：每 ${EVERY}s 检查一次，心跳 ${HEARTBEAT}s（日志 $STATE/alertd.log）"

while true; do
  J=$(ALERT_DRY=1 bash /root/lab/scripts/alert.sh 2>/dev/null | tail -1)
  HITS=$(printf '%s' "$J" | grep -o '"hits":"[^"]*' | sed 's/"hits":"//')
  FIM=$(printf '%s' "$J" | grep -o '"fim":"[^"]*' | sed 's/"fim":"//')
  NET=$(printf '%s' "$J" | grep -o '"net":"[^"]*' | sed 's/"net":"//')
  OLD=$(cat "$SNAP" 2>/dev/null)
  D=$(delta "$OLD" "$HITS")
  TS=$(date +%s)
  LAST=$(cat "$SENT" 2>/dev/null || echo 0)
  AGO=$((TS - LAST))

  REASON=""
  [ -n "$D" ] && REASON="规则命中增加 $D"
  if [ "$FIM" = "changed" ]; then REASON="${REASON}文件有变化 "; fi
  if [ -n "$NET" ] && [ "$NET" != "0" ] && [ "$NET" != "?" ]; then REASON="${REASON}网络越权 ${NET} 条 "; fi
  if [ -z "$REASON" ] && [ "$AGO" -ge "$HEARTBEAT" ]; then REASON="心跳（${AGO}s 未推送）"; fi

  if [ -n "$REASON" ]; then
    if [ -n "${WEBHOOK_URL:-}" ]; then
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
        -H 'Content-Type: application/json' -d "$J" "$WEBHOOK_URL")
      echo "[$(date '+%H:%M:%S')] 推送（$REASON）HTTP $code" >> "$STATE/alertd.log"
    else
      echo "[$(date '+%H:%M:%S')] 应推送（$REASON），但没配 WEBHOOK_URL" >> "$STATE/alertd.log"
    fi
    echo "$TS" > "$SENT"
    printf '%s\n' "$J" >> "$STATE/alerts.jsonl"
  else
    echo "[$(date '+%H:%M:%S')] 抑制（无新增，距上次 $AGO s）" >> "$STATE/alertd.log"
  fi

  printf '%s' "$HITS" > "$SNAP"
  sleep "$EVERY"
done
