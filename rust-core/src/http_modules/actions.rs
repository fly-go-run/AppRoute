use http::{header::*, HeaderMap, HeaderName, HeaderValue, Uri};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    str::FromStr,
    time::{Duration, Instant},
};

/// The instance's `ModuleBudget` body and script heap limits.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub body: usize,
    pub heap: usize,
}
impl Limits {
    pub(crate) fn of(b: &crate::platform::ModuleBudget) -> Self {
        Self {
            body: b.body_bytes,
            heap: b.heap_bytes,
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pattern: String,
    #[serde(default)]
    name: String,
    action: String,
    #[serde(default)]
    response: bool,
    #[serde(default)]
    argument: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    body: bool,
}

pub struct Rule {
    pub pattern: Regex,
    pub response: bool,
    pub body: bool,
    action: Action,
    pub(super) limits: Limits,
}

enum Action {
    Reject,
    Redirect(u16, String),
    Path(String),
    Local(u16, String),
    Header(HeaderName, Option<HeaderValue>, bool),
    Replace(Regex, String),
    Script(Program),
}

fn regex(s: &str) -> Result<Regex, ()> {
    if s.is_empty() || s.len() > 1024 {
        return Err(());
    }
    RegexBuilder::new(s)
        .size_limit(128 * 1024)
        .dfa_size_limit(128 * 1024)
        .build()
        .map_err(|_| ())
}

pub(super) fn safe_header(s: &str) -> Result<HeaderName, ()> {
    let key = HeaderName::from_str(s).map_err(|_| ())?;
    if matches!(
        key.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "content-encoding"
            | "x-approute-debug"
            | "expect"
    ) {
        return Err(());
    }
    Ok(key)
}

impl Rule {
    pub fn compile(d: Definition, store: Store, limits: Limits) -> Result<Self, ()> {
        let pattern = regex(&d.pattern)?;
        if d.action != "script" && (d.argument.len() > 1024 || d.value.len() > 32768) {
            return Err(());
        }
        let action = match d.action.as_str() {
            "reject" if !d.response => Action::Reject,
            "301" | "302" | "307" | "308" if !d.response => {
                Action::Redirect(d.action.parse().map_err(|_| ())?, d.value)
            }
            "header" if !d.response => Action::Path(d.value),
            "local" if !d.response => {
                let code = d.argument.parse().map_err(|_| ())?;
                if !(200..=599).contains(&code) {
                    return Err(());
                }
                Action::Local(code, d.value)
            }
            "header-add" | "header-del" | "header-replace" => {
                let key = safe_header(&d.argument)?;
                let val = if d.action == "header-del" {
                    None
                } else {
                    Some(HeaderValue::from_str(&d.value).map_err(|_| ())?)
                };
                Action::Header(key, val, d.action == "header-add")
            }
            "replace" => Action::Replace(regex(&d.argument)?, d.value),
            "script" => Action::Script(Program::new(d.value, d.argument, d.name, store, limits)?),
            _ => return Err(()),
        };
        Ok(Self {
            pattern,
            response: d.response,
            body: matches!(action, Action::Replace(..)) || d.body,
            action,
            limits,
        })
    }

    pub fn run(&self, msg: &mut Message) -> Result<(), ()> {
        let url = msg.url.to_string();
        let limit = self.limits.body;
        match &self.action {
            Action::Reject => msg.local(403, "", limit)?,
            Action::Local(code, body) => msg.local(*code, body, limit)?,
            Action::Redirect(code, rep) => {
                let to = replace(&self.pattern, &url, rep, true, limit)?;
                let uri: Uri = to.parse().map_err(|_| ())?;
                if !matches!(uri.scheme_str(), Some("http" | "https"))
                    || uri.host().is_none()
                    || uri.authority().is_some_and(|x| x.as_str().contains('@'))
                {
                    return Err(());
                }
                msg.local(*code, "", limit)?;
                msg.headers
                    .insert(LOCATION, HeaderValue::from_str(&to).map_err(|_| ())?);
            }
            Action::Path(rep) if !msg.rewritten => {
                msg.path(&replace(&self.pattern, &url, rep, true, limit)?)?;
            }
            Action::Path(_) => (),
            Action::Header(key, value, append) => {
                if let Some(value) = value {
                    if *append {
                        msg.headers.append(key, value.clone());
                    } else {
                        msg.headers.insert(key, value.clone());
                    }
                } else {
                    msg.headers.remove(key);
                }
            }
            Action::Replace(re, rep) => {
                let body = msg.body.as_ref().ok_or(())?;
                msg.body = Some(replace(re, body, rep, false, limit)?);
            }
            Action::Script(code) => script(code, msg, self.response, self.body)?,
        }
        Ok(())
    }
}

pub struct Message {
    pub method: String,
    pub url: Uri,
    pub headers: HeaderMap,
    pub body: Option<String>,
    pub status: Option<u16>,
    pub rewritten: bool,
}
impl Message {
    fn local(&mut self, code: u16, body: &str, limit: usize) -> Result<(), ()> {
        if !(200..=599).contains(&code) || body.len() > limit {
            return Err(());
        }
        self.status = Some(code);
        self.body = Some(body.to_owned());
        self.headers.clear();
        self.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        Ok(())
    }

    fn path(&mut self, new: &str) -> Result<(), ()> {
        if new.len() > 8192 {
            return Err(());
        }
        let to: Uri = new.parse().map_err(|_| ())?;
        if to.scheme() != self.url.scheme()
            || to.authority() != self.url.authority()
            || !to.path().starts_with('/')
        {
            return Err(());
        }
        self.url = to;
        self.rewritten = true;
        Ok(())
    }
}

// Bound both expansion and work for a large number of zero-length matches.
fn replace(re: &Regex, text: &str, rep: &str, first: bool, limit: usize) -> Result<String, ()> {
    let mut result = String::new();
    let mut offset = 0;
    if rep.matches('$').count() > 16 {
        return Err(());
    }
    // In a module "$1x" denotes the first capture followed by "x".
    // Rust regex would otherwise treat "1x" as a single capture name.
    let mut template = String::with_capacity(rep.len());
    let mut chars = rep.chars().peekable();
    while let Some(ch) = chars.next() {
        template.push(ch);
        if ch == '$' {
            if chars.next_if_eq(&'$').is_some() {
                template.push('$');
            } else if chars.peek().is_some_and(char::is_ascii_digit) {
                template.push('{');
                while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                    template.push(digit);
                }
                template.push('}');
            }
        }
    }
    for (n, cap) in re.captures_iter(text).enumerate() {
        if n >= 4096 {
            return Err(());
        }
        let m = cap.get(0).ok_or(())?;
        result.push_str(&text[offset..m.start()]);
        cap.expand(&template, &mut result);
        if result.len() > limit {
            return Err(());
        }
        offset = m.end();
        if first {
            break;
        }
    }
    result.push_str(&text[offset..]);
    if result.len() > limit {
        Err(())
    } else {
        Ok(result)
    }
}

fn runtime<T>(
    heap: usize,
    job: impl for<'js> FnOnce(rquickjs::Ctx<'js>, &std::sync::atomic::AtomicU64) -> rquickjs::Result<T>,
) -> Result<T, ()> {
    let rt = rquickjs::Runtime::new().map_err(|_| ())?;
    rt.set_memory_limit(heap);
    rt.set_max_stack_size(256 * 1024);
    let start = Instant::now();
    let wait = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let timer = wait.clone();
    rt.set_interrupt_handler(Some(Box::new(move || {
        let elapsed = start.elapsed();
        elapsed > Duration::from_secs(12)
            || elapsed
                > Duration::from_micros(80_000 + timer.load(std::sync::atomic::Ordering::Relaxed))
    })));
    let ctx = rquickjs::Context::full(&rt).map_err(|_| ())?;
    ctx.with(|ctx| job(ctx, &wait)).map_err(|_| ())
}

pub type Store = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>;
pub struct Program {
    code: String,
    argument: String,
    name: String,
    store: Store,
    limits: Limits,
}
impl Program {
    pub fn new(
        code: String,
        argument: String,
        name: String,
        store: Store,
        limits: Limits,
    ) -> Result<Self, ()> {
        if code.trim().is_empty()
            || code.len() > 262144
            || code.contains('\0')
            || argument.len() > 4096
            || name.len() > 128
        {
            return Err(());
        }
        runtime(limits.heap, |ctx, _| {
            ctx.globals().set("__source", code.as_str())?;
            ctx.eval::<rquickjs::Function,_>(r#"new Function('$request','$response','$done','$argument','$trigger','$cronexp','$input','$persistentStore','$notification','$script','$environment','console','$utils','$httpClient','fetch','setTimeout','clearTimeout','"use strict";\n'+__source)"#).map(|_|())
        })?;
        Ok(Self {
            code,
            argument,
            name,
            store,
            limits,
        })
    }
    pub fn invoke(
        &self,
        req: Value,
        resp: Value,
        trigger: &str,
        cronexp: &str,
        mut client: Option<&mut dyn FnMut(Value) -> Value>,
    ) -> Result<(Value, String), ()> {
        let mut stored = self.store.lock().map_err(|_| ())?;
        let data = json!({
            "request": req, "response": resp, "argument": self.argument, "name": self.name,
            "stored": *stored, "trigger": trigger, "cronexp": cronexp, "job": client.is_some()
        })
        .to_string();
        let limit = self.limits.body;
        let output = runtime(self.limits.heap, |ctx, wait| {
            ctx.globals().set("__input", data)?;
            ctx.globals().set("__source", self.code.as_str())?;
            let step = ctx.eval::<rquickjs::Function, _>(include_str!("runtime.js"))?;
            let mut reply = String::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut requests = 0;
            for _ in 0..28 {
                ctx.drain_jobs().map_err(|_| rquickjs::Error::Exception)?;
                let raw: String = step.call((reply.as_str(),))?;
                if raw.len() > limit + 65536 {
                    break;
                }
                let Ok(envelope) = serde_json::from_str::<Value>(&raw) else {
                    break;
                };
                if envelope.get("values").is_some() {
                    return Ok(raw);
                }
                if envelope.get("again") == Some(&Value::Bool(true)) {
                    continue;
                }
                let Some(op) = envelope.get("op") else { break };
                let Some(send) = client.as_mut() else { break };
                let before = Instant::now();
                if before >= deadline || raw.len() > 49152 {
                    break;
                }
                if let Some(delay) = op["delay"].as_u64().filter(|ms| *ms <= 2000) {
                    std::thread::sleep(Duration::from_millis(delay).min(deadline - before));
                    reply = "{}".into();
                } else {
                    requests += 1;
                    if requests > 4 {
                        break;
                    }
                    reply = send(op.clone()).to_string();
                }
                wait.fetch_add(
                    before.elapsed().as_micros() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(rquickjs::Error::Exception)
        })?;
        if output.len() > limit + 65536 {
            return Err(());
        }
        let mut envelope: Value = serde_json::from_str(&output).map_err(|_| ())?;
        let next: std::collections::BTreeMap<String, String> =
            serde_json::from_value(envelope["values"].take()).map_err(|_| ())?;
        if next.len() > 64 || next.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 32768 {
            return Err(());
        }
        *stored = next;
        Ok((
            envelope["result"].take(),
            envelope["notice"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(1024)
                .collect(),
        ))
    }
}

fn script(code: &Program, msg: &mut Message, response: bool, body: bool) -> Result<(), ()> {
    let mut headers = serde_json::Map::new();
    for (name, v) in &msg.headers {
        if safe_header(name.as_str()).is_ok() {
            if let Ok(s) = v.to_str() {
                headers.insert(name.to_string(), json!(s));
            }
        }
    }
    let mut req = json!({"url":msg.url.to_string(),"method":msg.method});
    let mut resp = json!({"status":msg.status});
    let target = if response { &mut resp } else { &mut req };
    target["headers"] = Value::Object(headers);
    if body {
        target["body"] = json!(msg.body)
    }
    let (patch, _) = code.invoke(req, resp, "", "", None)?;
    let code_limit = code.limits.body;
    if !patch.is_object() {
        return Err(());
    }
    let mut patch = &patch;
    if !response && patch.get("response").is_some() {
        patch = &patch["response"];
        if !patch.is_object() {
            return Err(());
        }
        let code = u16::try_from(
            patch
                .get("status")
                .map_or(Ok(200), |v| v.as_u64().ok_or(()))?,
        )
        .map_err(|_| ())?;
        msg.local(code, "", code_limit)?;
    }
    if let Some(url) = patch.get("url") {
        if msg.status.is_some() {
            return Err(());
        }
        msg.path(url.as_str().ok_or(())?)?;
    }
    if let Some(text) = patch.get("body") {
        if !body && (response || msg.status.is_none()) {
            return Err(());
        }
        msg.body = Some(
            text.as_str()
                .filter(|s| s.len() <= code_limit)
                .ok_or(())?
                .to_owned(),
        );
    }
    if let Some(map) = patch.get("headers") {
        let map = map.as_object().filter(|m| m.len() <= 64).ok_or(())?;
        for (name, val) in map {
            let name = safe_header(name)?;
            if val.is_null() {
                msg.headers.remove(name);
            } else {
                msg.headers.insert(
                    name,
                    HeaderValue::from_str(val.as_str().filter(|s| s.len() <= 4096).ok_or(())?)
                        .map_err(|_| ())?,
                );
            }
        }
    }
    if let Some(status) = patch.get("status") {
        if msg.status.is_none() {
            return Err(());
        }
        msg.status = Some(
            status
                .as_u64()
                .filter(|x| (200..=599).contains(x))
                .ok_or(())? as u16,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits::of(&crate::platform::Platform::current().budget.modules.unwrap())
    }

    fn script(source: &str, msg: &mut Message, response: bool, body: bool) -> Result<(), ()> {
        let p = Program::new(
            source.to_owned(),
            String::new(),
            "test".into(),
            Store::default(),
            limits(),
        )?;
        super::script(&p, msg, response, body)
    }
    fn message() -> Message {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("fixture"));
        headers.insert(COOKIE, HeaderValue::from_static("fixture"));
        Message {
            method: "POST".into(),
            url: "https://example.test/old".parse().unwrap(),
            headers,
            body: Some("input".into()),
            status: None,
            rewritten: false,
        }
    }

    #[test]
    fn callbacks_promises_and_restrictions() {
        let mut count = 0;
        let mut send = |op: Value| {
            count += 1;
            assert_eq!(op["method"], "GET");
            json!({"status":200,"headers":{},"body":"ok"})
        };
        for source in [
            "$httpClient.get('https://example.org/', (err,res,data)=>$done({content:data+res.status}))",
            "(async()=>{const r=await fetch('https://example.org/');$done({content:(await r.text())+r.status})})()",
            "setTimeout(async()=>{const r=await $httpClient.get('https://example.org/');$done({content:r.body+r.status})}, 1)",
        ] {
            let p=Program::new(source.into(),String::new(),"test".into(),Store::default(),limits()).unwrap();
            assert_eq!(p.invoke(Value::Null,Value::Null,"button","",Some(&mut send)).unwrap().0["content"],"ok200");
        }
        assert_eq!(count, 3);
        let mut msg = message();
        script(
            "Promise.resolve('ok').then(x=>$done({body:x+typeof $httpClient}))",
            &mut msg,
            false,
            true,
        )
        .unwrap();
        assert_eq!(msg.body.as_deref(), Some("okundefined"));
    }

    #[test]
    fn isolated_script_patch() {
        let mut msg = message();
        script("globalThis.seen=true; $done({body:$request.body+'!', headers:{'X-Test':Object.keys($request.headers).length.toString()}})",&mut msg,false,true).unwrap();
        assert_eq!(msg.headers["x-test"], "0");
        assert_eq!(msg.headers[AUTHORIZATION], "fixture");
        assert_eq!(msg.body.as_deref(), Some("input!"));
        script(
            "$done({body:typeof seen+' '+typeof fetch+' '+typeof process})",
            &mut msg,
            false,
            true,
        )
        .unwrap();
        assert_eq!(msg.body.as_deref(), Some("undefined undefined undefined"));
    }

    #[test]
    fn invalid_patches_are_refused() {
        for code in [
            "$done({url:'https://other.test/'})",
            "$done({headers:{Host:'other.test'}})",
            "$done({headers:{Cookie:'test'}})",
            "$done({headers:{'x-test':'a\\nb'}})",
            "$done({headers:{'Content-Length':'3'}})",
            "$done({body:'unexpected'})",
            "throw Error('private')",
            "0",
            "$done();$done()",
            "$done({body:'a'.repeat(32*1024*1024)})",
            "while(true){}",
        ] {
            assert!(script(code, &mut message(), false, false).is_err());
        }
    }

    #[test]
    fn bounded_expansion_and_same_origin() {
        let re = regex("(a)").unwrap();
        assert_eq!(
            replace(&re, "a b a", "$1x", false, limits().body).unwrap(),
            "ax b ax"
        );
        assert!(replace(&re, &"a".repeat(4097), "x", false, limits().body).is_err());
        let mut msg = message();
        assert!(msg.path("http://example.test/x").is_err());
        assert!(msg.path("https://example.test:8888/x").is_err());
        msg.path("https://example.test/next?q=1").unwrap();
        assert_eq!(msg.url.path(), "/next");
    }
}
