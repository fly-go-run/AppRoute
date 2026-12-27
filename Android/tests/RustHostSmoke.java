// Run with the compiled Kotlin classes and kotlin-stdlib; no device or Android runtime required.
// The source cache is the core's since PL2-M3: rust-core/tests/AndroidSources.java covers it through JNI.
import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import org.approute.android.TunnelNetwork;
import org.approute.android.TailnetLogin;

public final class RustHostSmoke {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    public static void main(String[] args) throws Exception {
        var login = TailnetLogin.INSTANCE;
        check(login.accepts("https://login.tailscale.com/a/example"));
        check(login.accepts("https://tailscale.com:443/"));
        for (String link : List.of("http://login.tailscale.com/", "https://not-tailscale.com/",
                "https://login.tailscale.com.example.org/", "https://user@tailscale.com/",
                "https://login.tailscale.com:8443/", "https://example.com%40tailscale.com/", "bad link")) {
            check(!login.accepts(link));
        }
        var network = TunnelNetwork.INSTANCE;
        var policies = Map.of("denied", "block", "forced", "proxy");
        byte[] dns = {10, 73, 0, 2};
        for (int protocol : new int[]{6, 17}) {
            check(network.decision(policies, null, protocol, dns, 53) == 0);
            check(network.decision(policies, null, protocol, dns, 443) == -1);
            check(network.decision(policies, null, protocol, new byte[]{1, 2, 3, 4}, 53) == -1);
            check(network.decision(policies, "denied", protocol, dns, 53) == -1);
            check(network.decision(policies, "forced", protocol, dns, 53) == 1);
            check(network.decision(policies, "ordinary", protocol, dns, 53) == 0);
        }
        var addresses = List.of(InetAddress.getByAddress(dns), InetAddress.getByName("127.0.0.1"),
                InetAddress.getByName("198.18.0.4"), InetAddress.getByName("192.0.2.1"));
        check("192.0.2.1:53".equals(network.upstream(addresses, false)));
        check(network.upstream(addresses, true) == null);
        check(network.upstream(addresses.subList(0, 3), false) == null);
        var handover = List.of(InetAddress.getByName("198.19.255.255"), InetAddress.getByName("::ffff:198.18.0.2"),
                InetAddress.getByName("192.168.100.1"));
        check("192.168.100.1:53".equals(network.upstream(handover, false)));
        check(network.upstream(handover, true) == null);
        var v6 = InetAddress.getByName("2001:db8::1");
        check(("[" + v6.getHostAddress() + "]:53").equals(network.upstream(List.of(v6), false)));

        System.out.println("PASS Android Tailscale login URLs, DNS ownership and upstream filtering");
    }
}
