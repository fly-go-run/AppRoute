(function () {
    "use strict";
    const {request, response, argument, name, stored, trigger, cronexp, job} = JSON.parse(__input);
    const values = Object.assign(Object.create(null), stored);
    const store = Object.freeze({
        read(key = name) { return values[String(key)] ?? null; },
        write(value, key = name) {
            if (typeof value !== "string" || String(key).length > 128 || value.length > 16384) return false;
            values[String(key)] = value;
            return true;
        },
        remove(key = name) { return delete values[String(key)]; }
    });
    let notice = "", result, called = false, failed = false;
    const notification = Object.freeze({
        post(title, subtitle, body) {
            notice = [title, subtitle, body].filter(Boolean).join("\n").slice(0, 1024);
        }
    });
    const done = (value = {}) => {
        if (called) throw Error();
        result = value;
        called = true;
    };
    const noop = () => {};
    const queue = [];
    let active, count = 0, timer = 0;
    const enqueue = (method, input, callback) => {
        if (typeof callback !== "function") {
            return new Promise((resolve, reject) => enqueue(method,input,(e,r,data) =>
                e ? reject(Error(e)) : resolve({...r, body:data, data})));
        }
        if (!job || called || ++count > 4) throw Error("Request limit");
        const o = typeof input === "string" ? {url:input} : input;
        if (!o || typeof o.url !== "string" || o["binary-mode"] || o.policy || o["skip-cert-verify"]) throw Error("Unsupported options");
        const body = typeof o.body === "object" && o.body !== null ? JSON.stringify(o.body) : String(o.body ?? "");
        const op = {url:o.url,method,body,headers:o.headers ?? {},timeout:o.timeout == null ? null : Number(o.timeout)};
        queue.push({op, callback});
    };
    const client = {};
    for (const m of ["get","head","post","put","patch","delete","options"]) {
        client[m] = (input, cb) => enqueue(m.toUpperCase(), input, cb);
    }
    client.request = (input, cb) => enqueue(String(input.method || "GET").toUpperCase(), input, cb);
    Object.freeze(client);
    const fetchText = async (url, options = {}) => {
        const r = await client.request({...options, url: String(url)});
        const h = r.headers;
        return {status:r.status,ok:r.status >= 200 && r.status < 300,
            headers:{get:k=>h[String(k).toLowerCase()] ?? null},
            text:async()=>r.body, json:async()=>JSON.parse(r.body)};
    };
    const setTimer = (cb, ms, ...args) => {
        if (!job || ++timer > 8 || typeof cb !== "function" || !(Number(ms || 0) <= 2000)) throw Error("Timer limit");
        queue.push({id:timer, op:{delay:Math.max(0, Math.floor(ms || 0))}, callback:()=>cb(...args)});
        return timer;
    };
    const clear = id => {
        const i = queue.findIndex(item => item.id === id);
        if (i >= 0) queue.splice(i,1);
        if (active && active.id === id) active.callback = noop;
    };
    const observe = p => { if (p && typeof p.then === "function") Promise.resolve(p).catch(()=>{ failed=true; }); };
    const run = new Function("$request","$response","$done","$argument","$trigger","$cronexp","$input",
        "$persistentStore","$notification","$script","$environment","console","$utils",
        "$httpClient","fetch","setTimeout","clearTimeout",'"use strict";\n' + __source);
    const input = trigger ? {purpose:"panel", panelName:name} : undefined;
    if (job) Object.assign(globalThis, {$httpClient:client,fetch:fetchText,setTimeout:setTimer,clearTimeout:clear});
    observe(run(request ?? undefined,response ?? undefined,done,argument,trigger || undefined,cronexp || undefined,
        input,store,notification,{name,startTime:Date.now()},{"app-name":"AppRoute"},
        {log:noop,warn:noop,error:noop,info:noop},
        {stringFromUTF8:a=>decodeURIComponent(Array.from(a,n=>"%"+n.toString(16).padStart(2,"0")).join(""))},
        job ? client : undefined,job ? fetchText : undefined,job ? setTimer : undefined,job ? clear : undefined));
    return function step(reply) {
        if (active) {
            const cb = active.callback;
            active = null;
            const {error,body,...res} = JSON.parse(reply);
            observe(cb(error || null, error ? null : res, error ? null : body));
            return '{"again":true}';
        }
        if (failed) throw Error();
        if (called) return JSON.stringify({result,values,notice});
        active = queue.shift();
        if (!active) return '{"waiting":true}';
        return JSON.stringify({op:active.op});
    };
})()
