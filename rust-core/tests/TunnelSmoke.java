import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

// Use the actual Android Kotlin class with a host build of the JNI library.
// Only the native methods and empty-policy callback run on the test JVM.
public final class TunnelSmoke {
    private static Object tunnel;
    private static Object call(String name, Object... args) throws Exception {
        for (Method method : tunnel.getClass().getDeclaredMethods()) {
            if (method.getName().equals(name) && method.getParameterCount() == args.length) {
                method.setAccessible(true);
                return method.invoke(tunnel, args);
            }
        }
        throw new NoSuchMethodException(name);
    }
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }
    public static void main(String[] args) throws Exception {
        tunnel = Class.forName("org.approute.android.RustTunnel").getField("INSTANCE").get(null);
        byte[] inspect = "inspect".getBytes(StandardCharsets.UTF_8);
        byte[] node = "trojan://test@127.0.0.1:443#test".getBytes(StandardCharsets.UTF_8);
        byte[] parsed = (byte[]) call("documentCall", inspect, null, node, null, null, null);
        check(new String(parsed, StandardCharsets.UTF_8).contains("\"nodes\":1"));
        check(call("documentCall", inspect, null, new byte[]{0}, null, null, null) == null);
        byte[] doc = Files.readAllBytes(Path.of(args[1]));
        long core = (Long) call("start", doc);
        check(core != 0);
        try {
            byte[] cmd = "{\"op\":\"history\"}".getBytes(StandardCharsets.UTF_8);
            check(new String((byte[]) call("control", core, cmd), StandardCharsets.UTF_8).equals("[]"));
            check((Boolean) call("hook", core, true));
            check((Long) call("probe", core, "DIRECT".getBytes(StandardCharsets.UTF_8)) == 0L);
            check((Integer) call("measure", 0L) < 0);
            call("networkChanged", core);
            // PL2-M3: a sources directory must be absolute and its key 32 bytes; a core
            // started without sources has none to report.
            check((Long) call("sourcesOpen", "relative".getBytes(StandardCharsets.UTF_8), new byte[32], false) == 0L);
            check((Long) call("sourcesOpen", "/nonexistent".getBytes(StandardCharsets.UTF_8), new byte[31], false) == 0L);
            check(call("control", core, "{\"op\":\"sources\"}".getBytes(StandardCharsets.UTF_8)) == null);
            check(!(Boolean) call("apply", core, new byte[]{0}));
            check((Boolean) call("apply", core, doc));
            check((Boolean) call("choose", core, "出口".getBytes(StandardCharsets.UTF_8),
                    "REJECT".getBytes(StandardCharsets.UTF_8)));
            check((Long) call("attach", core, -1) == 0L);
            long session = (Long) call("attach", core, Integer.valueOf(args[0]));
            check(session != 0);
            try {
                check((Boolean) call("active", session));
                System.out.println("TUN READY");
                check(System.in.read() == 1);
                String status = new String((byte[]) call("status", core), StandardCharsets.UTF_8);
                check(status.contains("\"dnsQueries\":1"));
                check(status.contains("\"selected\":\"REJECT\""));
                byte[] sample = "{\"op\":\"trafficSample\",\"group\":\"出口\"}".getBytes(StandardCharsets.UTF_8);
                String compact = new String((byte[]) call("control", core, sample), StandardCharsets.UTF_8);
                check(compact.contains("\"selected\":\"REJECT\"") && !compact.contains("members"));
            } finally {
                call("detach", session);
            }
        } finally {
            call("stop", core);
        }
    }
}
