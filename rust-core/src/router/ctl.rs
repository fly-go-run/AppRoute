//! `rabbod ctl …` (AG1): the command an agent runs over the owner's SSH
//! login. It asks the running daemon on its controller, with the address and
//! the secret of config.yaml, and prints one JSON object (`--text`: lines
//! for people). `guide`, `help` and `version` need no daemon.
use super::{
    agent::{mismatch, Command, Failure, Kind, Query, COMMANDS, VERSION},
    config,
};
use serde_json::{json, Map, Value};
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};

const GUIDE: &str = include_str!("guide.md");
/// More than the 30 s the controller gives one request.
const WAIT: Duration = Duration::from_secs(35);

#[derive(Debug, PartialEq)]
enum Action {
    Guide,
    Help,
    Version,
    Ask(&'static str, Map<String, Value>),
}

/// `--text` before a `--`, also when the rest is wrong: the error comes out
/// in the form that was asked for.
fn wants_text(args: &[String]) -> bool {
    args.iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--text")
}

/// Options may stand anywhere; after `--` everything is an argument. No
/// error repeats what was typed: it may be a pasted link.
fn parse(args: &[String]) -> Result<Action, Failure> {
    let bad = |message: &str| Failure::new("bad_request", message, "运行 rabbod ctl help 查看用法");
    // Refused whatever else they say, so before an option of the Mac's is
    // called unknown.
    let plain: Vec<_> = args.iter().map(String::as_str).collect();
    let plain: Vec<_> = plain.into_iter().filter(|a| !a.starts_with('-')).collect();
    if let Err(e) = Command::find(&plain) {
        if e.code == "needs_confirmation" {
            return Err(e);
        }
    }
    let mut words = Vec::new();
    let mut flags: Vec<(&str, Option<String>)> = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--" => {
                words.extend(rest.by_ref());
                break;
            }
            "--text" => continue,
            "--help" | "-h" => return Ok(Action::Help),
            "--version" => return Ok(Action::Version),
            _ => {}
        }
        if !arg.starts_with('-') || arg == "-" {
            words.push(arg);
            continue;
        }
        let option = arg
            .strip_prefix("--")
            .ok_or_else(|| bad("有不认识的选项"))?;
        let (name, inline) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (option, None),
        };
        // Its command may come later, which checks the option again.
        let field = COMMANDS
            .iter()
            .flat_map(Command::options)
            .find(|o| o.name == name)
            .ok_or_else(|| bad("有不认识的选项"))?;
        let name = field.name;
        let value = match (field.kind, inline) {
            (Kind::Switch, None) => None,
            (Kind::Switch, Some(_)) => return Err(bad(&format!("--{name} 不带值"))),
            (_, Some(v)) => Some(v),
            (_, None) => Some(
                rest.next()
                    .ok_or_else(|| bad(&format!("--{name} 缺少值")))?
                    .clone(),
            ),
        };
        flags.push((name, value));
    }
    if words.is_empty() {
        return if flags.is_empty() {
            Ok(Action::Help)
        } else {
            Err(bad("缺少命令"))
        };
    }
    let all: Vec<_> = words.iter().map(|w| w.as_str()).collect();
    let command = Command::find(&all)?;
    let words = &words[command.name.split(' ').count()..];
    let wrong = |message: &str| Failure::new("bad_request", message, &command.usage());
    if words.len() > command.arguments.len() {
        return Err(wrong("参数太多，带空格的名称要加引号"));
    }
    // A number that is none stays text, which the query refuses.
    let value = |kind: Kind, text: String| match kind {
        Kind::Number(..) => text.parse::<u64>().map_or(json!(text), |n| json!(n)),
        _ => json!(text),
    };
    let mut args = Map::new();
    for (field, word) in command.arguments.iter().zip(words) {
        args.insert(field.name.into(), value(field.kind, word.to_string()));
    }
    for (name, text) in flags {
        let Some(field) = command.options().find(|o| o.name == name) else {
            return Err(wrong(&format!("{} 没有 --{name}", command.name)));
        };
        let value = match text {
            None => json!(true),
            Some(text) => value(field.kind, text),
        };
        if matches!(field.kind, Kind::List) {
            let list = args.entry(name).or_insert(json!([]));
            list.as_array_mut().expect("a list").push(value);
            continue;
        }
        if args.insert(name.into(), value).is_some() {
            return Err(wrong(&format!("--{name} 重复")));
        }
    }
    Ok(match command.name {
        "guide" => Action::Guide,
        "help" => Action::Help,
        "version" => Action::Version,
        name => {
            Query::new(name, &args)?;
            Action::Ask(name, args)
        }
    })
}

/// 1 refused or failed, 2 wrong usage, 3 the daemon cannot be asked, 4 for
/// the owner to do.
fn exit_status(answer: &Value) -> u8 {
    if answer["ok"] == true {
        return 0;
    }
    match answer["error"]["code"].as_str().unwrap_or_default() {
        "bad_request" | "unknown_command" => 2,
        "not_running" | "no_response" | "config_unreadable" => 3,
        "needs_confirmation" => 4,
        _ => 1,
    }
}

/// The controller of config.yaml: its address, as reached from this host,
/// and its secret.
fn controller() -> Result<(SocketAddr, String), Failure> {
    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct Part {
        controller: config::Controller,
    }
    let unreadable = |message: &str| {
        Failure::new(
            "config_unreadable",
            message,
            "用能读取 /etc/rabbod/config.yaml 的用户（通常是 root）运行，并用 rabbod -check 检查配置",
        )
    };
    let path = std::env::var_os("RABBOD_CONF").unwrap_or("/etc/rabbod/config.yaml".into());
    let text = std::fs::read_to_string(path).map_err(|_| unreadable("读不到 config.yaml"))?;
    // The parser's own words could quote the file.
    let part: Part =
        serde_yaml_ng::from_str(&text).map_err(|_| unreadable("config.yaml 格式有误"))?;
    let listen = match part.controller.listen.as_str() {
        "" => "127.0.0.1:9091",
        listen => listen,
    };
    let mut address =
        config::address(listen).map_err(|_| unreadable("controller.listen 格式有误"))?;
    if address.ip().is_unspecified() {
        address.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
    // The port of a shadow instance, as for the service scripts.
    if let Some(port) = std::env::var("RABBOD_CTRL_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
    {
        address.set_port(port)
    }
    Ok((address, part.controller.secret))
}

/// One request on the daemon's controller. This process is not the daemon:
/// its socket needs no mark, the address is this host's own.
fn ask(address: SocketAddr, secret: &str, body: &str) -> Result<Value, Failure> {
    let silent = || Failure::new("no_response", "rabbod 没有回答", "稍后再试一次");
    let exchange = || -> io::Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(WAIT))?;
        stream.set_write_timeout(Some(WAIT))?;
        write!(
            stream,
            "POST /ctl HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {secret}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply)?;
        Ok(reply)
    };
    let reply = exchange().map_err(|e| match e.kind() {
        io::ErrorKind::ConnectionRefused => Failure::new(
            "not_running",
            "rabbod 没有运行",
            "用 /etc/init.d/rabbod status 查看服务，启动前先征得用户同意",
        ),
        _ => silent(),
    })?;
    let text = std::str::from_utf8(&reply).map_err(|_| silent())?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(silent)?;
    match head.split(' ').nth(1).unwrap_or_default() {
        "200" => serde_json::from_str(body).map_err(|_| silent()),
        // A daemon from before this command.
        "404" => Err(mismatch()),
        "401" => Err(Failure::new(
            "no_response",
            "rabbod 不接受 config.yaml 里的密钥",
            "controller.secret 改过以后要重启 rabbod 才生效，先征得用户同意",
        )),
        "503" => Err(Failure::new("busy", "rabbod 正忙", "稍后再试")),
        _ => Err(silent()),
    }
}

fn run(action: &Action) -> Result<Value, Failure> {
    let data = match action {
        Action::Guide => unreachable!("printed as it is"),
        Action::Help => {
            let commands = COMMANDS
                .iter()
                .map(|c| json!({"name":c.name,"usage":c.usage(),"summary":c.summary}))
                .collect::<Vec<_>>();
            json!({"commands":commands,"options":[{"name":"--text","summary":"输出给人看的文字"}]})
        }
        Action::Version => json!({"version":env!("CARGO_PKG_VERSION")}),
        Action::Ask(name, args) => {
            let (address, secret) = controller()?;
            let body = json!({"v":VERSION,"command":name,"args":args}).to_string();
            return ask(address, &secret, &body);
        }
    };
    Ok(json!({"ok":true,"data":data}))
}

pub(super) fn main(args: &[OsString]) -> u8 {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let parsed = parse(&args);
    let (name, answer) = match &parsed {
        Ok(Action::Guide) => {
            print(GUIDE);
            return 0;
        }
        Ok(action) => {
            let name = match action {
                Action::Ask(name, _) => name,
                Action::Version => "version",
                _ => "help",
            };
            (name, run(action).unwrap_or_else(|e| e.json()))
        }
        Err(e) => ("", e.json()),
    };
    if wants_text(&args) {
        print(&(text(name, &answer) + "\n"))
    } else {
        print(&format!("{answer}\n"))
    }
    exit_status(&answer)
}

/// A reader that closes the pipe early (`| head`) is no error.
fn print(text: &str) {
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

/// The answer for a person, made from the JSON: it cannot say more.
fn text(command: &str, answer: &Value) -> String {
    if answer["ok"] != true {
        let error = &answer["error"];
        let mut lines = vec![word(&error["message"])];
        lines.extend(error["hint"].as_str().map(String::from));
        lines.extend(list(&error["candidates"]).map(|c| format!("  {}", word(c))));
        return lines.join("\n");
    }
    let data = &answer["data"];
    let mut lines = Vec::new();
    match command {
        "help" => return rows(&json!({"items":data["commands"]}), &["usage", "summary"]),
        "version" => return word(&data["version"]),
        "nodes" => return rows(data, &["name", "source", "type", "delay", "delayMs"]),
        "groups" => return rows(data, &["name", "type", "now"]),
        "subs" => return rows(data, &["name", "host", "nodes", "updatedAt", "error"]),
        "devices" => return rows(data, &["name", "address", "policy", "target"]),
        "sub refresh" => return rows(data, &["name", "host", "nodes", "updatedAt"]),
        "ruleset refresh" => return format!("已更新 {}", word(&data["name"])),
        "connections" => {
            return rows(
                data,
                &["device", "host", "port", "network", "rule", "chain"],
            )
        }
        "test" => return row(data, &["name", "node", "delay", "delayMs"]),
        "status" => {
            let on = if data["on"] == true {
                "已接管局域网"
            } else {
                "没有接管局域网"
            };
            lines.push(format!("Rabbo {on}"));
            lines.push(format!("模式 {}", word(&data["mode"])));
            lines.push(format!("网络 {}", word(&data["network"])));
            lines.push(format!("出口 {}", row(&data["exit"], &["group", "node"])));
            let problems = list(&data["problems"]["items"]);
            lines.extend(problems.map(|p| format!("问题 {}", word(&p["text"]))));
            let change = &data["change"];
            if change.is_object() {
                lines.push(format!(
                    "待保留 {}",
                    row(change, &["id", "command", "deadline"])
                ));
            }
        }
        "rules" => {
            lines.push(format!("模式 {}", word(&data["mode"])));
            let strict = &data["strict"];
            for d in list(&strict["domains"]).chain(list(&strict["cidrs"])) {
                lines.push(format!("严格 {} {}", word(d), word(&strict["target"])));
            }
            lines.extend(list(&data["custom"]["items"]).map(word));
            lines.push(rows(&data["ruleSets"], &["name", "target", "count"]));
        }
        "why" => {
            let route = &data["route"];
            lines.push(row(data, &["host", "port", "network"]));
            lines.push(format!("结论 {}", word(&data["verdict"])));
            if data["device"].is_string() {
                lines.push(format!("设备 {}", word(&data["device"])));
            }
            lines.push(format!("规则 {}", row(route, &["rule", "payload"])));
            lines.push(format!("出口 {}", word(&route["chain"])));
            let steps = list(&data["steps"]);
            lines.extend(steps.map(|s| row(s, &["step", "outcome", "ms", "detail"])));
        }
        _ if data["changed"] == false => return "没有变化".into(),
        _ if data["changed"] == true => {
            let rows = list(&data["changes"]["items"]);
            lines.extend(rows.map(|c| row(c, &["kind", "name", "from", "to"])));
            let preview = &data["preview"];
            lines.push(format!(
                "最近 {} 个连接里有 {} 个主机会换出口",
                word(&preview["sampled"]),
                word(&preview["moved"])
            ));
            let hosts = list(&preview["hosts"]["items"]);
            lines.extend(hosts.map(|h| row(h, &["host", "device", "from", "to"])));
            let id = word(&data["change"]);
            lines.push(match data["state"].as_str() {
                Some("pending") => format!(
                    "已生效，{} 前运行 rabbod ctl keep {id} 保留",
                    word(&data["deadline"])
                ),
                Some(_) => format!("已保留 {id}"),
                None if list(&data["needsConfirmation"]).next().is_some() => {
                    "只是预演；这项改动要用户自己做".into()
                }
                None => "只是预演，没有改动".into(),
            });
        }
        "keep" => return format!("已保留 {}", word(&data["change"])),
        "revert" => {
            lines.push(format!("已撤回 {}", word(&data["change"])));
            if list(&data["conflicts"]).next().is_some() {
                lines.push("同时被别人改过的部分没有动".into());
            }
        }
        _ => return data.to_string(),
    }
    lines.retain(|l| !l.is_empty());
    lines.join("\n")
}
fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn word(v: &Value) -> String {
    match v {
        Value::Null => "—".into(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(word).collect::<Vec<_>>().join(" → "),
        v => v.to_string(),
    }
}
/// A field the object does not have is left out; an unknown one is a dash.
fn row(item: &Value, fields: &[&str]) -> String {
    let fields = fields.iter().filter_map(|f| item.get(*f));
    fields.map(word).collect::<Vec<_>>().join("\t")
}
fn rows(data: &Value, fields: &[&str]) -> String {
    let mut lines: Vec<_> = list(&data["items"]).map(|i| row(i, fields)).collect();
    if let Some(total) = data["total"].as_u64().filter(|n| *n > lines.len() as u64) {
        lines.push(format!("共 {total}"))
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// The cases the Mac's command line passes as well (AgentContractTests).
    #[test]
    fn the_shared_contract_holds() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/agent_contract.json")).unwrap();
        for case in list(&cases["arguments"]) {
            let words: Vec<String> = list(&case["argv"]).map(word).collect();
            let got = match parse(&words) {
                Ok(Action::Ask(name, args)) => json!({"command":name,"args":args}),
                Ok(Action::Help) => json!("help"),
                Ok(Action::Guide) => json!("guide"),
                Ok(Action::Version) => json!("version"),
                Err(e) => json!(e.code),
            };
            assert_eq!(got, case["is"], "{words:?}");
        }
        for (code, status) in cases["exit"].as_object().unwrap() {
            let answer = json!({"ok":false,"error":{"code":code}});
            assert_eq!(json!(exit_status(&answer)), *status, "{code}");
        }
        assert_eq!(exit_status(&json!({"ok":true,"data":{}})), 0);
    }

    #[test]
    fn errors_do_not_repeat_what_was_typed() {
        for words in [
            &["vless://secret@host"][..],
            &["status", "--url=https://a/secret"],
            &["status", "secret"],
            &["connections", "--limit", "secret"],
            &["why", "https://secret/"],
        ] {
            let error = parse(&args(words)).unwrap_err().json().to_string();
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn options_are_the_routers_own() {
        assert_eq!(
            parse(&args(&["why", "a.com", "--device", "tv", "--udp"])),
            Ok(Action::Ask(
                "why",
                json!({"target":"a.com","device":"tv","udp":true})
                    .as_object()
                    .unwrap()
                    .clone()
            ))
        );
        for words in [&["why", "a.com", "--app", "x"][..], &["log"], &["apps"]] {
            assert!(parse(&args(words)).is_err(), "{words:?}");
        }
        assert!(wants_text(&args(&["status", "--text"])));
        assert!(!wants_text(&args(&["test", "--", "--text"])));
    }

    #[test]
    fn the_guide_names_every_command() {
        for c in COMMANDS {
            assert!(
                GUIDE.contains(&format!("`rabbod ctl {}", c.name)),
                "{}",
                c.name
            );
        }
    }

    #[test]
    fn text_is_made_for_every_answer() {
        let nodes = json!({"ok":true,"data":{"items":[
            {"name":"香港","source":"manual","type":"VLESS","delay":"ok","delayMs":86}],"total":2}});
        assert_eq!(text("nodes", &nodes), "香港\tmanual\tVLESS\tok\t86\n共 2");
        let error = json!({"ok":false,"error":{"message":"重名","hint":"再试","candidates":["a"]}});
        assert_eq!(text("test", &error), "重名\n再试\n  a");
        for c in COMMANDS {
            text(c.name, &json!({"ok":true,"data":{}}));
        }
    }
}
