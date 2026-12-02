# 中继部署与运维

## 用发布镜像启动

镜像 [`hidewnd/protoorigin-relay:0.3.2`](https://hub.docker.com/r/hidewnd/protoorigin-relay/tags) 支持 Linux AMD64 和 ARM64。已有 HTTPS 反向代理的主机只需要 Docker。以下命令适用于代理运行在宿主机的情况。

```sh
docker run -d --name protoorigin-relay --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v protoorigin-relay-data:/data \
  hidewnd/protoorigin-relay:0.3.2
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/health
docker cp protoorigin-relay:/data/relay.sqlite.bootstrap ./中继首绑凭据.txt
```

首次启动会创建 SQLite 数据库，并在同一个卷内生成只有容器用户可读写的单次首绑凭据。请在自己的私密目录执行复制命令，将凭据交给首台设备。首绑后可以删除凭据文件。重建容器时挂回同一个命名卷，设备绑定和密文会保留。已有部署可继续通过 `PROTOORIGIN_BOOTSTRAP_FILE` 挂载原有凭据；显式指定的文件必须存在。若空库旁已留有同名凭据文件，服务会拒绝覆盖，可核实归属后通过该环境变量显式指定它。

将反代的 HTTPS 站点转发到 `http://127.0.0.1:8080`，桌面端填写有受信任证书的 HTTPS 地址。容器内端口为 8080，镜像自带数据库健康检查，以 UID 10001 运行。使用宿主机目录代替命名卷时，该目录须允许 UID 10001 写入。需要自带 HTTPS 代理时，使用下方 Compose 示例。

## 通过 Compose 部署

以下命令从项目根目录运行，要求 Docker Engine、支持 `--wait` 的 Compose 和 Python 3。镜像构建上下文为项目根目录，Dockerfile 为 `relay/Dockerfile`。只有 Nginx 向主机发布 HTTPS 8743；数据库没有主机端口。反代关闭访问日志，错误日志仅记 critical，不记录认证头、请求正文和配对内容。

### 默认 SQLite

```sh
python3 deploy/ops.py --runtime "$PWD/deploy/runtime" --project protoorigin init
# 将有效 TLS 完整证书链和私钥放到以下位置：
# deploy/runtime/certs/server.crt
# deploy/runtime/certs/server.key
cd deploy
docker compose up -d
```

以上默认路径直接支持 `docker compose up -d`，不设置数据库参数、不启动独立数据库。首次缺少本地镜像时 Compose 按 Dockerfile 构建；代码更新后加 `--build` 重建。后续示例重新从项目根目录运行。`init` 创建随机单次首绑凭据，位置为 `runtime/secrets/bootstrap`。请通过安全渠道交给首台设备，不放进 shell 参数、聊天、日志或版本控制。整个 runtime 目录为秘密部署材料，勿提交仓库。secret 目录权限 0700，文件 0444，使容器内非 root 用户可读，主机其他用户不可遍历目录。证书私钥只需 Nginx root 可读。默认 SQLite 位于命名卷 `protoorigin_relay_data` 的 `/data/relay.sqlite`，整个 `/data` 持久化，重建容器不丢失记录。删除卷会丢失数据。

可用 `python3 deploy/ops.py --runtime "$PWD/deploy/runtime" --project protoorigin up` 执行构建、启动和健康等待。更改端口在 init 时加 `--port 9743`；现有实例修改 runtime/.env 中的 `HTTPS_PORT`。自定义 runtime 或端口时使用 ops.py up，它会加载 runtime/.env；直接 Compose 则须显式传入 `--env-file deploy/runtime/.env`（从根目录运行时同时传 `-f deploy/compose.yml`）。支持从 shell 设置 `PROTOORIGIN_IMAGE` 使用同一预构建镜像。开发证书须包含目标域名或 IP 的 SAN，此次桌面安装包内置了 `192.168.3.61` 使用的开发 CA，直连 `https://192.168.3.61:8743` 时会验证该地址与证书。其他中继使用系统信任的 HTTPS 证书。

## PostgreSQL、MySQL、MongoDB

每个独立实例只选一种后端，以下以 PostgreSQL 为例；MySQL 将 `pgsql` 换为 `mysql`，MongoDB 换为 `mongodb`。

```sh
python3 deploy/ops.py --runtime "$PWD/deploy/runtime-pgsql" --project protoorigin-pgsql init --backend pgsql --port 8743
# 安装该 runtime 的 certs/server.crt、certs/server.key
docker compose --env-file deploy/runtime-pgsql/.env -p protoorigin-pgsql \
  -f deploy/compose.yml -f deploy/compose.pgsql.yml up -d --build
```

三份 override 分别提供 PostgreSQL 18、MySQL 8.4（InnoDB）和 MongoDB 8.0。PostgreSQL 18 的持久卷挂载到 `/var/lib/postgresql`。MongoDB 首次健康检查初始化单节点 `rs0` 副本集，主节点就绪后才启动中继，以支持事务。此示例 MongoDB 不开启数据库认证，仅适用于该 Compose 私有网络和可信容器；不要把其他不可信容器加入网络，不要发布数据库端口。需要共享数据库或认证时使用已有受控副本集及下述外部数据库配置。

连接已有数据库时仅组合 `compose.yml` 与 `compose.external.yml`，不使用含本地数据库的 override。在 `.env` 中设置 `PROTOORIGIN_DB_DRIVER=pgsql`（或 mysql/mongodb），将实际连接串写到 `PROTOORIGIN_SECRET_DIR` 对应目录的 `db_url` 文件。连接串按以下格式，密码中特殊字符须 URL 编码：

```text
postgresql://USER:PASSWORD@HOST:5432/DATABASE
mysql://USER:PASSWORD@HOST:3306/DATABASE
mongodb://USER:PASSWORD@HOST:27017/DATABASE?replicaSet=rs0&authSource=admin
```

中继只从 `/run/secrets/db_url` 读取连接串。驱动未知、连接不可用或缺少 secret 会使启动失败，不回退到 SQLite。`GET /health` 检查实际所选数据库，失败返回 503。更换驱动不迁移原数据。外部数据库的网络、TLS 与备份账号由数据库管理者配置；下述自动脚本针对示例自带数据库，外部实例使用对应原生命令在独立目标库执行。

## 成对备份和恢复

运维快照保留库标识、密文、变更和设备状态，是敏感材料。它与桌面导出的用户加密备份用途不同。秘密、Compose 配置、证书应另外安全保管，不放入数据库快照。`ops.py` 备份会停止 proxy 和 relay，数据库继续运行，完成后恢复服务；安排维护窗口。失败快照缺少 manifest，不能恢复。

```sh
python3 deploy/ops.py --runtime "$PWD/deploy/runtime" --project protoorigin backup "$PWD/snapshots/2026-12-01"

# 必须使用全新的 runtime、Compose 项目名和持久卷；原实例保持原样。
python3 deploy/ops.py --runtime "$PWD/deploy/recovered" --project protoorigin-recovered init --backend sqlite --port 9743
# 安装 recovered/certs/server.crt、server.key，再执行恢复。
python3 deploy/ops.py --runtime "$PWD/deploy/recovered" --project protoorigin-recovered restore "$PWD/snapshots/2026-12-01"
python3 deploy/ops.py --runtime "$PWD/deploy/recovered" --project protoorigin-recovered up
```

外库示例使用完全相同的 backup/restore 指令，init 时选择与快照相同的 `--backend pgsql|mysql|mongodb`。恢复脚本拒绝已有容器或卷的目标项目。恢复期间只启动目标数据库，不发布代理；从快照写入后运行 `python -m relay.server reset --bootstrap-out /data/restored-bootstrap`，使所有旧设备凭据、配对和幂等结果失效，更新游标代次，保留原库标识、密文和变更，生成新的单次首绑凭据写回 recovered/secrets/bootstrap，然后停止在未对外开放状态。先核对目标、证书、后端和文件权限，再运行 up；检查 `/health`、从完好本地库重新绑定并核对库标识。旧客户端必须重新绑定，并按新代次完整对账，不能沿用旧序号跳过本地差异。

脚本对应的数据库原生命令如下。所有后端在停写后取得一致快照，恢复到同类型的新数据库；不要将恢复命令指向原实例。

| 后端 | 备份 | 恢复 |
| --- | --- | --- |
| SQLite | Python `sqlite3.Connection.backup`，输出完整 SQLite 主文件 | 写到新卷 `/data/relay.sqlite`，不复用旧 WAL/SHM |
| PostgreSQL | `pg_dump -U protoorigin -d protoorigin -Fc` | `pg_restore -U protoorigin -d protoorigin --exit-on-error --no-owner` |
| MySQL | `mysqldump -u protoorigin --single-transaction --no-tablespaces protoorigin` | `mysql -u protoorigin protoorigin < database.dump` |
| MongoDB | `mongodump --db protoorigin --archive` | `mongorestore --archive --stopOnError < database.dump` |

MySQL 密码从 secret 读取到单个子进程的 `MYSQL_PWD`，不出现在命令参数和日志。PostgreSQL 示例通过容器内本地 Unix socket 访问。MongoDB 仅备份本应用数据库，停写期间不能有其他写者。恢复数据库后必须先 reset 再暴露访问，避免快照中曾被撤销的设备凭据重新生效。ops 不删除原部署、不自动删除任何卷或快照。
