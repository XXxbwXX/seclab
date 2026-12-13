#!/bin/bash
# 第四步：蓝队检测脚本
# 日志来源：日志中心 10.10.20.60 的 /var/log/central.log
#   web 访问日志  —— docker syslog driver（RFC5424 / UDP 514）
#   db 错误日志   —— 同上
#   db 审计日志   —— dbaudit 采集器读 mysql.general_log 后打出，同样经 syslog driver
# 用法：bash /root/lab/scripts/step4-detect.sh

RAW=$(docker exec lab-log cat /var/log/central.log 2>/dev/null)
# web 的 Apache 访问日志：去掉 syslog 信封，还原成 combined 格式
LOG=$(printf '%s\n' "$RAW" | grep -E 'web\[[0-9]+\]:? [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ - - \[' | sed -E 's/^.*web\[[0-9]+\]:? //')
# 文件服务器 / 内部应用的访问日志
FILES=$(printf '%s\n' "$RAW" | grep -E 'files\[[0-9]+\]:? ' | sed -E 's/^.*files\[[0-9]+\]:? //')
APP=$(printf '%s\n' "$RAW" | grep -E 'app\[[0-9]+\]:? ' | sed -E 's/^.*app\[[0-9]+\]:? //')
# 数据库审计日志：采集器输出的 db-audit 记录行
# 只取 time= 开头的真实记录（滤掉采集器自己的启动提示），并按整行去重：
# 采集器补发历史时会产生重复，event_time+thread+cmd 相同的行只可能是同一条记录
AUDIT=$(printf '%s\n' "$RAW" | grep -E 'dbaudit\[[0-9]+\]:? db-audit time=' | sed -E 's/^.*dbaudit\[[0-9]+\]:? //' | awk '!seen[$0]++')

echo "### 蓝队检测：日志中心 /var/log/central.log ###"
echo "原始行数：$(printf '%s\n' "$RAW" | wc -l)"
echo "其中 web 访问日志：$(printf '%s\n' "$LOG" | grep -c .)"
echo "其中 db 错误日志：$(printf '%s\n' "$RAW" | grep -c 'db\[')"
echo "其中 files 访问日志：$(printf '%s\n' "$FILES" | grep -c .)"
echo "其中 app 访问日志：$(printf '%s\n' "$APP" | grep -c .)"
echo "其中 db 审计日志：$(printf '%s\n' "$AUDIT" | grep -c .)"
echo "时间范围：$(printf '%s\n' "$LOG" | head -1 | awk '{print $4}') ~ $(printf '%s\n' "$LOG" | tail -1 | awk '{print $4}')"
echo

echo "----- R1 SQL 注入特征（UNION SELECT / 单引号 %27 / 注释符 --+）-----"
printf '%s\n' "$LOG" | grep -Ei 'union[+ ]+select|%27|--\+' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | grep -Eci 'union[+ ]+select|%27|--\+')"
echo

echo "----- R2 敏感对象访问（secrets / information_schema / mysql.user / 文件操作）-----"
printf '%s\n' "$LOG" | grep -Ei 'secrets|information_schema|mysql\.user|load_file|outfile' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | grep -Eci 'secrets|information_schema|mysql\.user|load_file|outfile')"
echo

echo "----- R3 LIKE 通配符滥用（q=%25 就是 %）-----"
printf '%s\n' "$LOG" | grep -E 'q=%25' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | grep -Ec 'q=%25')"
echo

echo "----- R4 登录行为：失败(200) 与 成功(302) 次数，按来源 IP -----"
printf '%s\n' "$LOG" | awk '$6 ~ /POST/ && $7=="/login.php" { if ($9==200) f[$1]++; if ($9==302) s[$1]++ } END { for (ip in s) printf "  %s  失败=%d  成功=%d\n", ip, f[ip], s[ip] }' | sort
echo

echo "----- R5 响应体大小排行（search.php，按字节降序，正常的约 1456）-----"
printf '%s\n' "$LOG" | awk '$7 ~ /search\.php/ && $9==200 { printf "  %s  %s  %s  %s字节\n", $4, $1, $7, $10 }' | sort -k4 -n -r | head -8
echo

echo "----- R6 工具指纹（User-Agent 统计）-----"
printf '%s\n' "$LOG" | grep -Eo '"[^"]*"$' | sort | uniq -c | sort -rn | sed 's/^/  /'
echo

echo "----- R7 来源 IP 请求数 -----"
printf '%s\n' "$LOG" | awk '{ ip[$1]++ } END { for (i in ip) printf "  %s  请求数=%d\n", i, ip[i] }' | sort
echo

echo "----- R8 未登录访问受保护页面（302 跳登录）-----"
printf '%s\n' "$LOG" | awk '$9==302 && ($7=="/search.php" || $7=="/search.fixed.php" || $7=="/index.php")' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | awk '$9==302 && ($7=="/search.php" || $7=="/search.fixed.php" || $7=="/index.php")' | wc -l)"
echo

echo "----- R9 高危：注入特征 + 响应体明显变大（>1700 字节，疑似读出额外数据）-----"
printf '%s\n' "$LOG" | awk '$7 ~ /search\.php/ && $9==200 && $10>1700' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | awk '$7 ~ /search\.php/ && $9==200 && $10>1700' | wc -l)"
echo

echo "----- R14 文件服务器上的机密文件被下载（.csv/.txt/.xlsx/.pdf 且状态 200）-----"
printf '%s\n' "$FILES" | grep -E '"(GET|HEAD) /[^"]*\.(csv|txt|xlsx|xls|pdf|docx)' | grep ' 200 ' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$FILES" | grep -E '"(GET|HEAD) /[^"]*\.(csv|txt|xlsx|xls|pdf|docx)' | grep -c ' 200 ')"
echo

echo "----- R15 命令注入特征（URL 参数里出现命令分隔符 ; | 反引号 或 \$( ）-----"
printf '%s\n' "$LOG" | grep -Ei '[?&](host|q|cmd|file|path|name)=[^ "]*((%3b|%3B|;|%7c|\||%60|\`)|(%24|\$)\(|%26%26|&&)' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | grep -Eci '[?&](host|q|cmd|file|path|name)=[^ "]*((%3b|%3B|;|%7c|\||%60|\`)|(%24|\$)\(|%26%26|&&)')"
echo

echo "----- R16 下载执行（URL 里同时出现 curl/wget 和 http，典型的落地脚本）-----"
printf '%s\n' "$LOG" | grep -Ei '(curl|wget)[+%20][^ "]*http' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$LOG" | grep -Eci '(curl|wget)[+%20][^ "]*http')"
echo

echo "===== 以下是数据库审计日志（db-audit）的规则 ====="
echo

echo "----- R10 数据库远程连接（cmd=Connect 且来源不是 localhost）-----"
printf '%s\n' "$AUDIT" | awk '{i=index($0,"user="); j=index($0," sql="); u=substr($0,i+5,j-i-5); if ($0 ~ /cmd=Connect/ && u !~ /localhost/) print "  " $0}'
echo "  命中行数：$(printf '%s\n' "$AUDIT" | awk '{i=index($0,"user="); j=index($0," sql="); u=substr($0,i+5,j-i-5); if ($0 ~ /cmd=Connect/ && u !~ /localhost/) n++} END{print n+0}')"
echo

echo "----- R11 敏感查询（系统表 / 机密表 / 权限 / 文件读写）-----"
printf '%s\n' "$AUDIT" | grep 'cmd=Query' | grep -Ei 'mysql\.user|information_schema|corp\.secrets|into +outfile|load_file|show +grants' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$AUDIT" | grep 'cmd=Query' | grep -Eci 'mysql\.user|information_schema|corp\.secrets|into +outfile|load_file|show +grants')"
echo

echo "----- R12 全表读取（FROM corp.* 且没有 WHERE）-----"
printf '%s\n' "$AUDIT" | grep 'cmd=Query' | grep -Ei 'from +corp\.' | grep -Eiv 'where' | sed 's/^/  /'
echo "  命中行数：$(printf '%s\n' "$AUDIT" | grep 'cmd=Query' | grep -Ei 'from +corp\.' | grep -Eiv 'where' | wc -l)"
echo

echo "----- R13 关联：同一个 thread 里 远程连接 + 敏感/全表查询 -----"
printf '%s\n' "$AUDIT" | awk '
{
  lines[NR]=$0
  th=""; if (match($0,/thread=[0-9]+/)) th=substr($0,RSTART+7,RLENGTH-7)
  t[NR]=th
  i=index($0,"user="); j=index($0," sql="); u=substr($0,i+5,j-i-5); sql=tolower(substr($0,j+5))
  if ($0 ~ /cmd=Connect/ && u !~ /localhost/) remote[th]=1
  if ($0 ~ /cmd=Query/ && (sql ~ /mysql\.user|information_schema|corp\.secrets|into +outfile|load_file|show +grants/ || (sql ~ /from +corp\./ && sql !~ /where/))) sens[NR]=1
}
END {
  c=0
  for (k=1;k<=NR;k++) if (sens[k] && (t[k] in remote)) { print "  " lines[k]; c++ }
  print "  命中行数：" c
}'
