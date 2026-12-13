# Sigma 检测规则

16 条检测规则对应的 7 条 Sigma 规则，可以直接导入支持 Sigma 的 SIEM（Elastic、Splunk、Sentinel 等）。

| 文件 | 对应检测脚本里的规则 | 盯的是什么 |
|---|---|---|
| `web-sql-injection.yml` | R1 / R2 / R9 | URI 里的注入特征 |
| `web-command-injection.yml` | R15 | 命令分隔符进了 URL 参数 |
| `web-stager-download.yml` | R16 | 命令注入后来拉脚本执行 |
| `web-login-bruteforce.yml` | R4 | 登录接口高频失败 |
| `mysql-remote-root-connect.yml` | R10 | root 从远程连库 |
| `mysql-sensitive-query.yml` | R11 / R12 | 查系统表、机密表、读写文件 |
| `files-secret-download.yml` | R14 | 文档类文件被下载 |

## 怎么用

**Elastic Security**：Rules → Import，选 yml 文件即可（Elastic 7.x 之后原生支持 Sigma 子集）。

**Splunk**：用 `sigma convert -t splunk web-sql-injection.yml`（sigma-cli）转成 SPL。

**没有 SIEM 也能验证**：这些规则表达的东西，`scripts/step4-detect.sh` 里的 grep/awk 已经在本环境验证过一遍，
命中的真实日志行都在 `docs/step4-blue-team.md` 里。

## 字段名要按实际日志调整

Sigma 里的字段是通用名，导进 SIEM 前要按自己的解析结果映射：

| Sigma 字段 | 本环境对应的东西 |
|---|---|
| `src_ip` | Apache/nginx 访问日志的第一个字段 |
| `uri` | 请求行里的路径加查询串 |
| `cs-method` / `sc-status` | 请求方法 / 状态码 |
| `user_host` / `command_type` / `argument` | `mysql.general_log` 的对应列（采集器输出成 `user=… cmd=… sql=…`） |

## 老实说

- 这些规则**没有在真实 SIEM 上跑过**，只是按 Sigma 规范写的；字段映射和语法要按目标平台微调。
- `web-login-bruteforce.yml` 用了 Sigma 的聚合语法（`count() by src_ip`），
  不同版本的 sigma-cli 对它的支持程度不一样，导入失败的话改成后端自己的聚合查询。
- 阈值（5 分钟 10 次）是拍脑袋定的，真实环境要按业务量调。
