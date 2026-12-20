package org.approute.android;

import java.io.File;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import org.json.JSONObject;
import org.json.JSONArray;

// Run only against a debug APK on the selected test device, without installation or VPN.
public final class AndroidModules {
    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }
    private static Object call(String name, Object... args) throws Exception {
        for (Method m : RustTunnel.class.getDeclaredMethods()) {
            if (m.getName().equals(name) && m.getParameterCount() == args.length) {
                m.setAccessible(true);
                return m.invoke(RustTunnel.INSTANCE, args);
            }
        }
        throw new NoSuchMethodException(name);
    }
    private static byte[] wire(byte[] doc, Mode mode) throws Exception {
        return (byte[])call("config", doc, mode);
    }
    private static RouteModule module(String text, Map<String,String> scripts) {
        ModuleSource source = new ModuleSource(text, "", scripts, Collections.singletonMap("PROXY","节点选择"),Collections.emptyMap());
        ModulePlan plan = new ModulePlan(source);
        if (plan.getError() != null) throw new AssertionError(plan.getName() + " " + plan.getError());
        return new RouteModule(UUID.randomUUID().toString(),true, source,null);
    }
    private static RouteModule sample(String name) throws Exception {
        return module(new String(Files.readAllBytes(new File(name + ".sgmodule").toPath()),StandardCharsets.UTF_8),Collections.emptyMap());
    }
    private static String request(String path) throws Exception {
        try (java.net.Socket s = new java.net.Socket("127.0.0.1",17890)) {
            s.setSoTimeout(5000);
            s.getOutputStream().write(("GET http://demo.example.test/" + path + " HTTP/1.1\r\n"
                + "Host: demo.example.test\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            for (int n; (n = s.getInputStream().read(chunk)) != -1;) out.write(chunk,0,n);
            return out.toString("UTF-8");
        }
    }

    public static void main(String[] args) throws Exception {
        byte[] base = ("{\"version\":1,\"profile\":{\"version\":1,\"groups\":[],\"ruleSets\":[]}," +
            "\"httpModules\":[{\"forged\":true}],\"rules\":\"MATCH,DIRECT\"}").getBytes(StandardCharsets.UTF_8);
        RouteModule rules = sample("Development");
        ModuleConfig routing = new ModuleConfig(Collections.singletonList(rules),0);
        JSONObject routed = new JSONObject(new String(routing.project(base)));
        check(!routed.has("httpModules") && routed.getString("rules").endsWith("DOMAIN-SUFFIX,example.test,节点选择\nMATCH,DIRECT"));
        RouteModule domain = module("[Rule]\nDOMAIN-SET,https://example.test/list,DIRECT", Collections.emptyMap());
        JSONObject projected = new JSONObject(new String(new ModuleConfig(Collections.singletonList(domain),0).project(base)));
        check(projected.getString("rules").startsWith("RULE-SET,mod-") && !projected.getString("rules").contains("https://"));
        check(projected.getJSONObject("profile").getJSONArray("ruleSets").getJSONObject(0).getString("behavior").equals("domain"));
        RouteModule scoped = module("[URL Rewrite]\n^http://demo\\.example\\.test/ad reject-dict", Collections.emptyMap());
        check(new ModulePlan(scoped.getSource()).getHttp().contains("demo.example.test"));
        ModuleSource params = new ModuleSource("#!arguments=host:one.test\n[Rule]\nDOMAIN,{{{host}}},DIRECT","",
            Collections.emptyMap(),Collections.emptyMap(),Collections.singletonMap("host","two.test"));
        check(new ModulePlan(params).getRules().get(0).getValue().equals("two.test"));
        String link = "https://example.test/demo.js?private";
        String code = "[Script]\nshow = type=generic,argument=\"x,y\",script-path=" + link;
        check(new ModulePlan(new ModuleSource(code,"",Collections.emptyMap(),Collections.emptyMap(),Collections.emptyMap())).getError() != null);
        RouteModule reviewed = module(code, Collections.singletonMap(link,"$done({title:$argument})"));
        ModuleConfig all = new ModuleConfig(Arrays.asList(sample("HTTPDebug"),rules,sample("Tasks"),reviewed,scoped,sample("AsyncPanel")), 17890);
        check(all.equals(ModuleConfig.Companion.decode(all.encode())));
        byte[] doc = all.project(base);
        check(!new String(doc).contains("private"));
        check(!new JSONObject(new String(wire(doc,Mode.DIRECT))).has("httpModules"));
        byte[] active = wire(doc,Mode.RULE);
        long sources = (Long)call("sourcesOpen", new File(".").getCanonicalPath().getBytes(StandardCharsets.UTF_8), new byte[32], true);
        check(sources != 0);
        long core;
        try { core = (Long)call("sourcesStart", sources, active, 0L); }
        finally { call("sourcesFree", sources); }
        check(core != 0);
        try {
            byte[] preview = "{\"op\":\"preview\",\"network\":\"tcp\",\"host\":\"metrics.example.test\",\"port\":443}".getBytes(StandardCharsets.UTF_8);
            check(new String((byte[])call("control",core,preview)).contains("REJECT"));
            check(request("hello").contains("Hello, AppRoute"));
            check(request("script").contains("\"result\":\"ok\""));
            check(request("ad").endsWith("{}"));
            byte[] status = "{\"op\":\"modulePanels\"}".getBytes(StandardCharsets.UTF_8);
            call("control",core,"{\"op\":\"modulePanels\",\"run\":2}".getBytes(StandardCharsets.UTF_8));
            boolean done = false;
            for (int i = 0; i < 100 && !done; i++) {
                Thread.sleep(30);
                String json = new String((byte[])call("control",core,status), StandardCharsets.UTF_8);
                done = json.contains("已执行 1 次") && json.contains("x,y");
            }
            check(done);
            JSONArray panels = new JSONArray(new String((byte[])call("control",core,status)));
            JSONObject browser=panels.getJSONObject(4);
            JSONObject network=new JSONObject().put("id",4).put("key",browser.getString("webKey"));
            JSONObject options=new JSONObject().put("method","GET").put("url","https://unapproved.example.test/");
            network.put("request",options);
            long request=(Long)call("webBegin",core,network.toString().getBytes(StandardCharsets.UTF_8));
            check(request!=0);
            check(new String((byte[])call("webFinish",request)).contains("Request denied"));
            if (args.length==1 && args[0].equals("online")) {
                options.put("url","https://www.apple.com/library/test/success.html");
                request=(Long)call("webBegin",core,network.toString().getBytes(StandardCharsets.UTF_8));
                check(request!=0);
                JSONObject data=new JSONObject(new String((byte[])call("webFinish",request)));
                check(data.getInt("status")==200 && data.getString("body").contains("Success"));
                System.out.println("PASS Android asynchronous HTTPS via native WebView broker");
            }
            check((Boolean)call("apply",core,wire(doc,Mode.GLOBAL)));
            check(new String((byte[])call("control",core,status)).equals("[]"));
            check(request("hello").startsWith("HTTP/1.1 405"));
            check((Boolean)call("apply",core,wire(new ModuleConfig(Collections.emptyList(),17890).project(base),Mode.RULE)));
            check(!new String((byte[])call("control",core,preview)).contains("REJECT"));
        } finally { call("stop",core); }
        System.out.println("PASS Android APK Kotlin, projection, route, HTTP, JS, binding, consent, JNI, timer, panel and modes");
    }
}
