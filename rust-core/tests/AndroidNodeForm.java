import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import top.recodex.rabbo.LinkPreview;
import top.recodex.rabbo.NodeLinkForm;
import top.recodex.rabbo.NodeReferences;
import top.recodex.rabbo.NodeSourcesKt;
import org.json.JSONObject;

// The Android node form (Android/.../NodeLinkForm.kt, a port of the Mac's NodeLinkForm) against the core it writes for: every link
// the form builds must be one the core's manual-node operations accept, an edit must carry what the form does not show, and the
// form's checks must say what is wrong before the core is asked. Runs on the host with the JNI library, like TunnelSmoke.
public final class AndroidNodeForm {
    private static Object tunnel;

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    private static JSONObject document(String op, String doc, String raw, String extra) throws Exception {
        Method call = null;
        for (Method m : tunnel.getClass().getDeclaredMethods()) if (m.getName().equals("documentCall")) call = m;
        call.setAccessible(true);
        byte[] out = (byte[]) call.invoke(tunnel, op.getBytes(StandardCharsets.UTF_8),
            doc == null ? null : doc.getBytes(StandardCharsets.UTF_8), raw.getBytes(StandardCharsets.UTF_8), null,
            extra == null ? null : extra.getBytes(StandardCharsets.UTF_8), null);
        check(out != null, op + " answered nothing");
        return new JSONObject(new String(out, StandardCharsets.UTF_8));
    }

    /** The core takes the link as a new manual node under its own name. */
    private static void accepted(String link, String name) throws Exception {
        JSONObject row = document("previewLinks", null, link, null).getJSONArray("rows").getJSONObject(0);
        check(row.getString("status").equals("new"), "core refused " + link + ": " + row);
        check(row.getString("name").equals(name), "core named " + link + " " + row);
    }

    public static void main(String[] args) throws Exception {
        tunnel = Class.forName("top.recodex.rabbo.RustTunnel").getField("INSTANCE").get(null);
        var form = NodeLinkForm.INSTANCE;
        String uuid = "00000000-0000-4000-8000-000000000001";
        String pbk = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc";
        var plus = form.parse("hy2://pw@a.example:443?obfs=salamander&obfs-password=ab+cd#s");
        check(plus != null && plus.getObfsPassword().equals("ab+cd"), "literal plus lost");
        // One link per protocol the form offers, as another client writes it.
        List<String> links = List.of(
            "vless://" + uuid + "@a.example:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.apple.com&fp=safari&pbk=" + pbk + "&sid=6ba85179e30d4fc2#%E4%B8%9C%E4%BA%AC%20Reality",
            "vless://" + uuid + "@a.example:443?encryption=none&security=tls&type=ws&path=%2Fws&host=cdn.example&sni=cdn.example#WS",
            "vless://" + uuid + "@a.example:443?encryption=none&security=tls&type=xhttp&mode=packet-up&path=%2Fx#XHTTP",
            "vmess://" + uuid + "@v.example:443?encryption=auto&type=ws&security=tls&path=%2Fv&sni=v.example#VMess",
            "hysteria2://secret@h.example:443,20000-30000/?sni=h.example&obfs=salamander&obfs-password=pass1234&up=50&down=200#Hy2",
            "tuic://" + uuid + ":pw@t.example:443?congestion_control=bbr&udp_relay_mode=quic&reduce_rtt=1&sni=t.example#TUIC",
            "trojan://pw@tr.example:443?type=ws&path=%2Ft&sni=tr.example&fp=chrome#Trojan",
            "ss://aes-256-gcm:pw%2Bx@s.example:8388#SS",
            "anytls://pw@any.example:443/?sni=any.example#AnyTLS");
        for (String link : links) {
            NodeLinkForm.Draft draft = form.parse(link);
            check(draft != null, "form cannot show " + link);
            check(form.problems(draft).isEmpty(), "form finds problems in " + link + ": " + form.problems(draft));
            // Unchanged, the link is written back byte for byte.
            check(form.link(draft, link).equals(link), "edit rewrote " + link + " as " + form.link(draft, link));
            // Written from the fields alone (as 添加节点… does), the core takes it and reads the same fields back.
            String fresh = form.link(draft, null);
            accepted(fresh, draft.getName());
            // A file import uses a qualified name and the local editor, not the manual-link writer.
            String imported = document("inspect", null, link, null).getJSONObject("document").toString();
            JSONObject request = new JSONObject().put("id", "android").put("target", draft.getName() + " · android");
            JSONObject info = document("sourceNode", imported, request.toString(), null);
            check(info.optBoolean("editable"), "imported node must be editable: " + draft.getName());
            request.put("action", "edit").put("revision", info.getString("revision"))
                .put("fields", new JSONObject().put("server", "updated.example").put("port", "8443"));
            String changed = document("changeSourceNode", imported, request.toString(), null).getJSONObject("document").toString();
            JSONObject reopened = document("sourceNode", changed, request.toString(), null).getJSONObject("fields");
            check(reopened.getString("server").equals("updated.example") && reopened.getString("port").equals("8443"),
                "reopened imported node must retain edits");
            check(document("changeSourceNode", changed, request.toString(), null).optString("error").equals("stale"),
                "stale form must not overwrite an edit");
            check(form.parse(fresh).equals(draft), "fields lost in " + fresh);
        }

        // An edit changes what was edited and carries the rest, unknown parameters included.
        String original = "trojan://pw@tr.example:443?alpn=h2&type=tcp&sni=old.example&fp=chrome#Old";
        NodeLinkForm.Draft edited = form.parse("trojan://pw@tr.example:8443?type=tcp&sni=new.example&fp=chrome#Old");
        String written = form.link(edited, original);
        check(written.equals("trojan://pw@tr.example:8443?alpn=h2&type=tcp&sni=new.example&fp=chrome#Old"), written);
        accepted(written, "Old");

        // A new VLESS writes encryption=none; the core accepts it.
        NodeLinkForm.Draft vless = form.parse("vless://" + uuid + "@n.example:443?security=reality&pbk=" + pbk + "#%E6%96%B0");
        // Reality without SNI: the form says so, and the core would refuse it.
        check(form.problems(vless).get(NodeLinkForm.FieldId.SNI) == NodeLinkForm.Problem.EMPTY, "reality without sni");
        check(document("previewLinks", null, form.link(vless, null), null).getJSONArray("rows").getJSONObject(0)
            .getString("status").equals("unsupported"), "core took reality without sni");
        vless = form.parse("vless://" + uuid + "@n.example:443?security=reality&sni=www.apple.com&pbk=" + pbk + "#%E6%96%B0");
        String built = form.link(vless, null);
        check(built.startsWith("vless://" + uuid + "@n.example:443?encryption=none&type=tcp&security=reality"), built);
        accepted(built, "新");

        // What the form says before the core is asked.
        check(form.parse("vless://not-a-uuid@:0?security=reality&pbk=short#x") == null, "a link without host is not a form");
        Map<NodeLinkForm.FieldId, NodeLinkForm.Problem> problems = form.problems(form.parse("vless://zz@a.example:443?security=reality&pbk=short#x"));
        check(problems.get(NodeLinkForm.FieldId.SECRET) == NodeLinkForm.Problem.UUID, problems.toString());
        check(problems.get(NodeLinkForm.FieldId.PUBLIC_KEY) == NodeLinkForm.Problem.PUBLIC_KEY, problems.toString());
        check(form.parse("hysteria2://@[2001:db8::1]:443,9-1/?obfs=salamander&obfs-password=ab#h") == null,
            "a reversed hop range is no form");
        check(form.parse("hysteria2://@[2001:db8::1]:443/?obfs=salamander&obfs-password=ab#h") != null, "IPv6 host");
        problems = form.problems(form.parse("hysteria2://@[2001:db8::1]:443/?obfs=salamander&obfs-password=ab#h"));
        check(problems.get(NodeLinkForm.FieldId.OBFS_PASSWORD) == NodeLinkForm.Problem.SHORT_PASSWORD, problems.toString());
        check(!problems.containsKey(NodeLinkForm.FieldId.HOST), "IPv6 literal is a valid host");
        check(form.nameProblem(" ", List.of(), List.of()) == NodeLinkForm.Problem.EMPTY, "empty name");
        check(form.nameProblem("direct", List.of(), List.of()) == NodeLinkForm.Problem.NAME_RESERVED, "built-in");
        check(form.nameProblem("节点选择", List.of("节点选择"), List.of()) == NodeLinkForm.Problem.NAME_RESERVED, "group");
        check(form.nameProblem("香港", List.of(), List.of("香港")) == NodeLinkForm.Problem.NAME_TAKEN, "taken");
        check(form.nameProblem("a,b", List.of(), List.of()) == NodeLinkForm.Problem.NAME_COMMA, "comma");
        check(form.nameProblem("香港 02", List.of("节点选择"), List.of("香港")) == null, "free name");
        // The Rust core refuses a TLS exception, and the form never writes one; one carried from a link stays (and is refused).
        check(document("previewLinks", null, "trojan://pw@x.example:443?allowInsecure=1#x", null)
            .getJSONArray("rows").getJSONObject(0).getString("status").equals("invalid"), "insecure accepted");
        // A pasted line that is no node is shown by its start: the preview carries the line.
        var preview = LinkPreview.Companion.parse(document("previewLinks", null, "ssr://YWJj\n" + links.get(7), null));
        check("ssr://YWJj".equals(preview.getRows().get(0).getLine()), "line of an unparsable row: " + preview.getRows());
        check(preview.getRows().get(1).getLine() == null && preview.getCount() == 1, "a node row carries no line");

        // Deleting a node: what breaks.
        JSONObject doc = document("addLinks", null, "trojan://pw@tr.example:443?type=tcp&sni=tr.example#T1", null).getJSONObject("document");
        doc.put("rules", "DOMAIN-SUFFIX,corp.example.com,T1\nDOMAIN,other.example,DIRECT\nMATCH,T1");
        doc.getJSONObject("profile").put("chains", new org.json.JSONArray().put(new JSONObject().put("node", "落地").put("via", "T1")));
        var references = NodeReferences.Companion.parse(document("nodeReferences", doc.toString(), "T1", null));
        check(references.equals(new NodeReferences(List.of(new kotlin.Pair<>("DOMAIN-SUFFIX", "corp.example.com"), new kotlin.Pair<>("MATCH", "")),
            List.of("落地"))), references.toString());
        check(NodeReferences.Companion.parse(document("nodeReferences", doc.toString(), "Other", null)).equals(new NodeReferences(List.of(), List.of())),
            "an unreferenced node breaks nothing");

        // Subscriptions: the form and the core accept http and https alike (a LAN host without TLS is the user's choice).
        for (String plain : List.of("http://192.168.1.2:8080/sub?token=x", "HTTP://nas.lan/sub", "https://sub.example/list?token=x")) {
            check(NodeSourcesKt.subscriptionAddressProblem(" " + plain + " ") == null, "form refused " + plain);
            JSONObject added = document("subscribe", null, plain, null);
            check(!added.has("error") && plain.equals(added.getJSONObject("document").getJSONObject("secrets").getString(added.getString("id"))),
                "core refused " + plain + ": " + added.optString("error"));
        }
        JSONObject plainSub = document("subscribe", null, "https://sub.example/list", null);
        JSONObject plainEdit = document("editSubscription", plainSub.getJSONObject("document").toString(), plainSub.getString("id"),
            new JSONObject().put("url", "http://10.0.0.2/list").toString());
        check(!plainEdit.has("error"), "core refused an http edit: " + plainEdit.optString("error"));
        for (String bad : List.of("ftp://sub.example/list", "sub.example/list")) {
            check("scheme".equals(NodeSourcesKt.subscriptionAddressProblem(bad)), "form accepted " + bad);
            check("url".equals(document("subscribe", null, bad, null).optString("error")), "core accepted " + bad);
        }
        check(NodeSourcesKt.subscriptionAddressProblem("  ") == null, "an empty address is not the scheme's fault");
        check("url".equals(document("subscribe", null, "http://user@nas.lan/sub", null).optString("error")), "userinfo accepted");
        System.out.println("PASS Android node form: 9 protocols round-trip through the core, edits carry, checks match, http and https subscriptions accepted");
    }
}
