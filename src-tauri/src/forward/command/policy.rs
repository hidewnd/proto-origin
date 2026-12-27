//! 以真实程序位置、操作对象和安全边界判断是否复核。程序名未收录本身不是风险，
//! 也不能据此认定它只读；普通程序仍须由用户批准原文或完整清单。
use super::{CommandScope, SecurityReason, SshReview};
use SecurityReason::*;

#[derive(Clone, Copy)]
pub(super) enum PathUse {
    Read,
    Modify,
    Remove,
}

/// 取出包装命令实际运行的程序，跳过带值选项，保留 -- 之后的全部参数。
fn operands<'a>(mut args: &'a [String], with_value: &[&str]) -> &'a [String] {
    while let Some((option, rest)) = args.split_first() {
        if option == "--" {
            return rest;
        }
        if !option.starts_with('-') || option == "-" {
            break;
        }
        args = if with_value.contains(&option.as_str()) {
            rest.get(1..).unwrap_or_default()
        } else {
            rest
        };
    }
    args
}

impl SshReview {
    pub(super) fn inspect_call(
        &mut self,
        words: &[String],
        input: Option<&str>,
        scripts: &mut Vec<String>,
    ) {
        use CommandScope::*;
        let mut calls = vec![words];
        while let Some(words) = calls.pop() {
            let Some((program, args)) = words.split_first() else {
                continue;
            };
            let name = program.rsplit('/').next().unwrap_or_default();
            if program.is_empty()
                || program
                    .trim_start_matches("$HOME/")
                    .trim_start_matches("${HOME}/")
                    .contains(['$', '`', '*', '?', '{', '('])
            {
                self.reasons.insert(DynamicCommand);
            }
            self.inspect_path(program, PathUse::Read);
            let first = args.first().map_or("", String::as_str);
            // 仅检查可执行位置。帮助查询和输出中的 sudo、参数中的命令字符串不代表执行。
            if matches!(name, "echo" | "printf" | "which" | "type")
                || (name == "command" && matches!(first, "-v" | "-V"))
            {
                continue;
            }
            // 切换到系统目录会改变后续相对路径操作的目标，按受保护目标处理。
            let usage = match name {
                "rm" | "mv" | "rmdir" => PathUse::Remove,
                "cd" | "pushd" | "cp" | "tee" | "touch" | "install" | "ln" | "truncate" | "dd"
                | "mkdir" | "chmod" | "chown" | "chgrp" => PathUse::Modify,
                "find" if args.iter().any(|a| a == "-delete") => PathUse::Modify,
                "sed"
                    if args
                        .iter()
                        .any(|a| a.starts_with("-i") || a.starts_with("--in-place")) =>
                {
                    PathUse::Modify
                }
                _ => PathUse::Read,
            };
            for arg in args {
                let value = if arg.starts_with('-') || name == "dd" {
                    arg.split_once('=').map_or(arg.as_str(), |(_, v)| v)
                } else {
                    arg.as_str()
                };
                self.inspect_path(value, usage);
            }

            match name {
                "sudo" | "sudoedit" | "doas" | "su" | "runuser" | "pkexec" | "setpriv" | "gosu"
                | "su-exec" => {
                    self.reasons.insert(SwitchUser);
                }
                "env" => {
                    let mut words = operands(args, &["-u", "--unset", "-C", "--chdir"]);
                    while let Some((assignment, rest)) = words.split_first() {
                        if !assignment.contains('=') {
                            break;
                        }
                        words = rest;
                    }
                    if args[..args.len() - words.len()]
                        .iter()
                        .any(|a| a == "-S" || a.starts_with("--split-string"))
                    {
                        self.reasons.insert(DynamicCommand);
                    }
                    calls.push(words);
                }
                "command" | "exec" | "time" | "nice" | "nohup" | "setsid" | "stdbuf"
                | "timeout" | "builtin" => {
                    let mut words = operands(
                        args,
                        &[
                            "-a",
                            "-n",
                            "-f",
                            "-o",
                            "-i",
                            "-e",
                            "-k",
                            "-s",
                            "--signal",
                            "--kill-after",
                        ],
                    );
                    if name == "timeout" {
                        words = words.get(1..).unwrap_or_default();
                    }
                    calls.push(words);
                }
                "sh" | "bash" | "zsh" | "ksh" | "dash" | "ash" => {
                    // 参数是静态 shell 源码时，复用同一解析器分析；来自管道或运行时生成的代码单独复核。
                    let flags = args
                        .iter()
                        .take_while(|a| a.starts_with('-') && a.as_str() != "--");
                    if let Some(i) = flags
                        .enumerate()
                        .find_map(|(i, a)| (!a.starts_with("--") && a.contains('c')).then_some(i))
                    {
                        if let Some(code) = args.get(i + 1) {
                            scripts.push(code.clone());
                        } else {
                            self.reasons.insert(DynamicCommand);
                        }
                    } else if operands(args, &[]).is_empty() || first == "-" {
                        if let Some(code) = input {
                            scripts.push(code.to_owned());
                        } else {
                            self.reasons.insert(InlineScript);
                        }
                    }
                }
                "xargs" => {
                    calls.push(operands(
                        args,
                        &["-I", "-n", "-P", "-s", "-L", "-d", "-a", "-E"],
                    ));
                }
                "eval" | "parallel" => {
                    self.reasons.insert(DynamicCommand);
                }
                "python" | "python2" | "python3" | "node" | "perl" | "ruby" | "php" | "lua" => {
                    if first.is_empty() || matches!(first, "-" | "-c" | "-e" | "-r" | "--eval") {
                        self.reasons.insert(InlineScript);
                    }
                }
                "find" => {
                    for clause in args.split(|a| a == ";" || a == "+") {
                        if let Some(i) = clause.iter().position(|a| {
                            matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                        }) {
                            calls.push(&clause[i + 1..]);
                        }
                    }
                }
                "ssh-add" | "ssh-keygen" | "ssh-copy-id" => {
                    self.reasons.insert(Credentials);
                }
                "ssh" | "scp" | "sftp" | "mosh" => {
                    self.reasons.insert(Remote);
                }
                "useradd" | "userdel" | "usermod" | "adduser" | "deluser" | "passwd"
                | "chpasswd" | "groupadd" | "groupmod" | "groupdel" | "gpasswd" | "chage"
                | "visudo" | "vipw" => {
                    self.reasons.insert(Accounts);
                }
                "chmod" if matches!(first, "+x" | "u+x" | "755" | "0755" | "644" | "0644") => {}
                "chmod" | "chown" | "chgrp" | "setfacl" | "setcap" | "chattr" | "setenforce"
                | "chcon" => {
                    self.reasons.insert(Permissions);
                }
                "iptables" | "ip6tables" | "nft" | "ufw" | "firewall-cmd" | "pfctl" | "crontab"
                | "mount" | "umount" | "modprobe" | "insmod" | "rmmod" | "shutdown" | "reboot"
                | "poweroff" | "halt" | "init" | "nsenter" | "chroot" | "fdisk" | "parted"
                | "wipefs" | "mkfs" | "sysctl" | "systemd-run" | "launchctl" => {
                    self.reasons.insert(SystemControl);
                }
                "hostname" if !first.is_empty() && !first.starts_with('-') => {
                    self.reasons.insert(SystemControl);
                }
                "ip" | "route"
                    if args.iter().any(|a| {
                        matches!(a.as_str(), "add" | "del" | "replace" | "set" | "flush")
                    }) =>
                {
                    self.reasons.insert(SystemControl);
                }
                "apt" | "apt-get" | "yum" | "dnf" | "pacman" | "apk" | "rpm" | "dpkg"
                    if !matches!(first, "list" | "show" | "search" | "info" | "-l" | "-q") =>
                {
                    self.reasons.insert(SystemControl);
                }
                "systemctl" | "service" => {
                    let operation = operands(args, &["-t", "--type", "-p", "--property"]);
                    let (action, units) = match operation {
                        [unit, action, ..] if name == "service" => {
                            (action.as_str(), std::slice::from_ref(unit))
                        }
                        [action, units @ ..] => (action.as_str(), units),
                        [] => continue,
                    };
                    let mut targets = units.iter().filter(|u| !u.starts_with('-')).peekable();
                    let middleware_only = targets.peek().is_some()
                        && targets.all(|u| middleware(u.trim_end_matches(".service")));
                    if middleware_only {
                        self.scopes.insert(Middleware);
                    }
                    let query = matches!(
                        action,
                        "status"
                            | "show"
                            | "cat"
                            | "is-active"
                            | "is-enabled"
                            | "list-units"
                            | "list-unit-files"
                    );
                    let routine = middleware_only
                        && matches!(
                            action,
                            "start"
                                | "stop"
                                | "reload"
                                | "restart"
                                | "try-restart"
                                | "reload-or-restart"
                        );
                    if !query && !routine && !args.iter().any(|a| a == "--user") {
                        self.reasons.insert(SystemControl);
                    }
                }
                "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose"
                | "kubectl" => {
                    self.scopes.insert(Container);
                    if let Some(inner) = self.container_command(args) {
                        calls.push(inner);
                    }
                }
                _ if middleware(name) => {
                    self.scopes.insert(Middleware);
                    // 中间件的普通查询、读写和运维随清单审批，账号、授权及安全配置变更需单独核对。
                    if sensitive_middleware_action(name, args, input) {
                        self.reasons.insert(MiddlewareAccess);
                    }
                }
                _ if name.starts_with("mkfs.") => {
                    self.reasons.insert(SystemControl);
                }
                _ => {}
            }
        }
    }

    fn container_command<'a>(&mut self, args: &'a [String]) -> Option<&'a [String]> {
        let mut sub = operands(
            args,
            &[
                "-H",
                "--host",
                "--context",
                "-n",
                "--namespace",
                "--kubeconfig",
                "-f",
                "--file",
                "-p",
                "--project-name",
            ],
        );
        if sub
            .first()
            .is_some_and(|s| matches!(s.as_str(), "compose" | "container"))
        {
            sub = operands(
                &sub[1..],
                &[
                    "-f",
                    "--file",
                    "-p",
                    "--project-name",
                    "--env-file",
                    "--profile",
                    "--project-directory",
                ],
            );
        }
        let (command, mut args) = sub.split_first()?;
        if matches!(
            command.as_str(),
            "login" | "logout" | "secret" | "auth" | "context" | "plugin"
        ) || (matches!(
            command.as_str(),
            "get" | "describe" | "create" | "delete" | "edit" | "patch"
        ) && operands(args, &["-n", "--namespace"])
            .first()
            .is_some_and(|arg| {
                matches!(
                    arg.as_str(),
                    "clusterrole" | "clusterrolebinding" | "rolebinding" | "secret" | "secrets"
                )
            }))
        {
            self.reasons.insert(Credentials);
        }
        if !matches!(command.as_str(), "exec" | "run" | "create" | "debug") {
            return None;
        }
        // 只解析容器名或镜像名前的运行参数。容器内命令独立分析，不能给它代填宿主机密码。
        while let Some((flag, rest)) = args.split_first() {
            if flag == "--" {
                args = rest;
                break;
            }
            if !flag.starts_with('-') {
                break;
            }
            let (key, value) = flag
                .split_once('=')
                .map_or((flag.as_str(), None), |(k, v)| (k, Some(v)));
            let takes_value = matches!(
                key,
                "-u" | "--user"
                    | "-w"
                    | "--workdir"
                    | "-e"
                    | "--env"
                    | "--env-file"
                    | "-c"
                    | "--container"
                    | "-n"
                    | "--namespace"
                    | "--name"
                    | "-p"
                    | "--publish"
                    | "--pid"
                    | "--ipc"
                    | "--network"
                    | "--net"
                    | "-v"
                    | "--volume"
                    | "--mount"
                    | "--cap-add"
                    | "--device"
                    | "--security-opt"
                    | "--entrypoint"
            );
            let val = value
                .or_else(|| rest.first().map(String::as_str))
                .unwrap_or("");
            match key {
                "--privileged" if value != Some("false") => {
                    self.reasons.insert(HostAccess);
                }
                "--cap-add" | "--device" | "--security-opt" => {
                    self.reasons.insert(HostAccess);
                }
                "--pid" | "--ipc" | "--network" | "--net" if val == "host" => {
                    self.reasons.insert(HostAccess);
                }
                "--user" | "-u" if matches!(val.split(':').next(), Some("0" | "root")) => {
                    self.reasons.insert(SwitchUser);
                }
                "-u0" | "-uroot" => {
                    self.reasons.insert(SwitchUser);
                }
                "--mount" => {
                    for field in val.split(',') {
                        if let Some(path) = field
                            .strip_prefix("src=")
                            .or_else(|| field.strip_prefix("source="))
                        {
                            self.inspect_path(path, PathUse::Modify);
                        }
                    }
                }
                "-v" | "--volume" => {
                    self.inspect_path(val.split(':').next().unwrap_or_default(), PathUse::Modify)
                }
                _ if key.starts_with("-v/") => self.inspect_path(
                    key[2..].split(':').next().unwrap_or_default(),
                    PathUse::Modify,
                ),
                _ => {}
            }
            args = if takes_value && value.is_none() {
                rest.get(1..).unwrap_or_default()
            } else {
                rest
            };
        }
        let inner = args.get(1..)?;
        let inner = if inner.first().is_some_and(|s| s == "--") {
            &inner[1..]
        } else {
            inner
        };
        (!inner.is_empty()).then_some(inner)
    }

    pub(super) fn inspect_path(&mut self, path: &str, usage: PathUse) {
        // 按远端 POSIX 路径组件归一化，避免把 /optical 当作 /opt，或漏掉 /opt/../etc。
        let mut parts = Vec::new();
        let mut rooted = path.starts_with('/');
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        rooted = true;
                    }
                }
                name => parts.push(name),
            }
        }
        let parts = parts.as_slice();
        let modifying = !matches!(usage, PathUse::Read);
        let Some(&base) = parts.first() else {
            if rooted && modifying {
                self.reasons.insert(SystemPath);
            }
            return;
        };
        match base {
            "opt" if rooted => {
                self.scopes.insert(CommandScope::Deployment);
            }
            "home" | "Users" if rooted => {
                self.scopes.insert(CommandScope::Home);
            }
            "~" | "$HOME" | "${HOME}" => {
                self.scopes.insert(CommandScope::Home);
            }
            "~root" => {
                self.reasons.insert(SystemPath);
            }
            "$PWD" | "${PWD}" | "$(pwd)" | "`pwd`" => {}
            _ if modifying && base.starts_with(['$', '`']) => {
                self.reasons.insert(DynamicPath);
            }
            _ => {}
        }

        // 凭据目录可以位于任意工作区。先检查凭据，再独立检查系统目标。
        if parts.iter().any(|p| {
            matches!(
                *p,
                ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".netrc"
                    | "authorized_keys"
                    | "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
            )
        }) || matches!(
            parts,
            [.., ".docker", "config.json"]
                | [.., "docker.sock" | "containerd.sock"]
                | ["proc", _, "environ"]
        ) {
            self.reasons.insert(Credentials);
        }
        let protected = match parts {
            ["etc", "os-release" | "hostname" | "issue" | "timezone"] => modifying,
            ["dev", "null" | "stdin" | "stdout" | "stderr" | "zero" | "random" | "urandom"]
            | ["dev", "fd", ..] => false,
            ["root" | "boot" | "sys" | "etc" | "dev", ..]
            | ["proc", "sys", ..]
            | ["var", "spool", "cron", ..]
            | ["var", "lib", "docker", ..] => true,
            ["bin" | "sbin" | "usr" | "lib" | "lib64" | "proc" | "run", ..] => modifying,
            ["home" | "Users" | "opt" | "var" | "*"] => matches!(usage, PathUse::Remove),
            _ => false,
        };
        if (rooted && protected)
            || (modifying && matches!(parts.last(), Some(&".profile" | &".bashrc" | &".zshrc")))
        {
            self.reasons.insert(SystemPath);
        }
    }
}

fn middleware(name: &str) -> bool {
    match name {
        "mysql"
        | "mariadb"
        | "mysqladmin"
        | "mysqldump"
        | "mysqld"
        | "psql"
        | "postgres"
        | "postgresql"
        | "pg_dump"
        | "pg_restore"
        | "redis"
        | "redis-cli"
        | "redis-server"
        | "mongo"
        | "mongosh"
        | "mongod"
        | "mongodump"
        | "mongorestore"
        | "nginx"
        | "openresty"
        | "caddy"
        | "rabbitmqctl"
        | "rabbitmq-server"
        | "rabbitmq-diagnostics"
        | "kafka"
        | "memcached"
        | "elasticsearch"
        | "clickhouse-client"
        | "etcdctl" => true,
        _ => name.starts_with("kafka-"),
    }
}

// 只在相应客户端的指令位置识别管理动作，避免把缓存值、普通查询中的单词误当成授权。
fn sensitive_middleware_action(name: &str, args: &[String], input: Option<&str>) -> bool {
    match name {
        "redis-cli" | "rabbitmqctl" | "mysqladmin" => {
            let op = operands(
                args,
                &[
                    "-h",
                    "-p",
                    "-u",
                    "-a",
                    "-n",
                    "-d",
                    "-U",
                    "-P",
                    "--host",
                    "--port",
                    "--user",
                    "--database",
                ],
            );
            let mut words = op.iter().map(|s| s.to_ascii_uppercase());
            match words.next().as_deref() {
                Some("CONFIG") => {
                    !matches!(words.next().as_deref(), Some("GET"))
                        || words
                            .any(|arg| matches!(arg.as_str(), "REQUIREPASS" | "MASTERAUTH" | "*"))
                }
                Some(
                    "ACL" | "FLUSHALL" | "FLUSHDB" | "SHUTDOWN" | "ADD_USER" | "DELETE_USER"
                    | "SET_PERMISSIONS" | "SET_USER_TAGS" | "CHANGE_PASSWORD" | "PASSWORD",
                ) => true,
                _ => false,
            }
        }
        "mysql" | "mariadb" | "psql" | "clickhouse-client" => {
            let statements = args.iter().enumerate().filter_map(|(i, arg)| {
                if i > 0
                    && matches!(
                        args[i - 1].as_str(),
                        "-c" | "-e" | "--command" | "--execute" | "--query"
                    )
                {
                    Some(arg.as_str())
                } else {
                    arg.strip_prefix("--command=")
                        .or_else(|| arg.strip_prefix("--execute="))
                        .or_else(|| arg.strip_prefix("--query="))
                        .or_else(|| arg.strip_prefix("-e"))
                        .or_else(|| arg.strip_prefix("-c"))
                }
            });
            statements
                .chain(input)
                .flat_map(|sql| sql.split(';'))
                .any(|stmt| {
                    let mut tokens = stmt.split_ascii_whitespace().map(str::to_ascii_uppercase);
                    match tokens.next().as_deref() {
                        Some("GRANT" | "REVOKE") => true,
                        Some("CREATE" | "ALTER" | "DROP") => matches!(
                            tokens.next().as_deref(),
                            Some("USER" | "ROLE" | "LOGIN" | "DATABASE" | "SYSTEM")
                        ),
                        Some("SET") => matches!(
                            tokens.next().as_deref(),
                            Some("PASSWORD" | "GLOBAL" | "ROLE")
                        ),
                        _ => false,
                    }
                })
        }
        "mongo" | "mongosh" => args.iter().map(String::as_str).chain(input).any(|arg| {
            [
                ".createUser(",
                ".updateUser(",
                ".dropUser(",
                ".grantRolesToUser(",
                ".dropDatabase(",
            ]
            .iter()
            .any(|action| arg.contains(action))
        }),
        _ => false,
    }
}
