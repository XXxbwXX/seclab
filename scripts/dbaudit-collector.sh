#!/bin/bash
# 数据库查询日志采集器
# 读 mysql.general_log（log_output=TABLE），把新记录打到 stdout，
# 由 docker syslog driver（RFC5424 / UDP 514）送到日志中心。
# 采集器自己的连接来自 10.10.20.61，输出时过滤掉，避免自己采自己。
# 游标存在 /state/cursor（挂载到宿主机），重启不会重复发送历史。
# 每 CLEAN_EVERY 轮清理一次 mysql.general_log，防止表无限增长。

DB_HOST=10.10.20.50
DB_USER=root
DB_PASS="${DB_ROOT_PASSWORD:-labroot}"   # 口令从环境变量读，不写死
SELF_IP=10.10.20.61
STATE=/state/cursor
CLEAN_EVERY=${CLEAN_EVERY:-12}   # 每 12 轮（约 1 分钟）清一次

mysql_q() {
  mysql -h "$DB_HOST" -u"$DB_USER" -p"$DB_PASS" -N -B -e "$1" 2>/dev/null
}

echo "db-audit 采集器启动，等待数据库就绪"
until mysql_q "SELECT 1" >/dev/null; do sleep 2; done

if [ -f "$STATE" ]; then
  LAST=$(cat "$STATE")
  echo "db-audit 采集器就绪，从游标继续：$LAST"
else
  LAST="1970-01-01 00:00:00.000000"
  echo "db-audit 采集器就绪，没有游标，从头采集"
fi

clean_log() {
  # 日志表不支持 DELETE（ERROR 1556），只能用 TRUNCATE。
  # 所以清之前先确认：除了采集器自己的查询，没有还没采集的记录。
  pending=$(mysql_q "SELECT COUNT(*) FROM mysql.general_log WHERE event_time > '$LAST' AND user_host NOT LIKE '%$SELF_IP%'")
  if [ -z "$pending" ]; then
    echo "db-audit 暂不清理：查不到未采集数"
    return
  fi
  if [ "$pending" != "0" ]; then
    echo "db-audit 暂不清理：还有 $pending 条未采集"
    return
  fi
  if mysql_q "TRUNCATE TABLE mysql.general_log"; then
    echo "db-audit 已清理 mysql.general_log（游标 $LAST）"
  else
    echo "db-audit 清理失败"
  fi
}

round=0
while true; do
  ROWS=$(mysql_q "SELECT event_time, thread_id, command_type, user_host, argument FROM mysql.general_log WHERE event_time > '$LAST' ORDER BY event_time")
  rc=$?
  if [ $rc -ne 0 ]; then
    echo "db-audit 采集失败（数据库连不上），本轮不清理"
    sleep 5
    continue
  fi
  if [ -n "$ROWS" ]; then
    while IFS=$'\t' read -r t tid cmd uh arg; do
      [ -n "$t" ] && LAST="$t"
      case "$uh" in
        *"$SELF_IP"*) continue ;;
      esac
      echo "db-audit time=$t thread=$tid cmd=$cmd user=$(printf '%s' "$uh" | tr -s ' ') sql=$arg"
    done <<< "$ROWS"
    printf '%s' "$LAST" > "$STATE"
  fi
  round=$((round+1))
  if [ "$round" -ge "$CLEAN_EVERY" ]; then
    round=0
    clean_log
  fi
  sleep 5
done
