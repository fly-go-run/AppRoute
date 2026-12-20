import java.util.List;
import org.approute.android.TunnelNetwork;

// PL2 M4: the Android tunnel's network levels (TunnelNetwork.change) on the
// compiled Kotlin class. 3 another network, 2 the path moved within the same
// network, 0 the same network again, null: DNS servers only.
public final class AndroidNetwork {
    private static void check(Integer want, Integer got, String what) {
        if (want == null ? got != null : !want.equals(got)) {
            throw new AssertionError(what + ": want " + want + ", got " + got);
        }
    }
    private static TunnelNetwork.Path path(String name, String... addresses) {
        return new TunnelNetwork.Path(name, List.of(addresses));
    }

    public static void main(String[] args) {
        TunnelNetwork net = TunnelNetwork.INSTANCE;
        TunnelNetwork.Path wifi = path("wlan0", "192.168.1.20", "2001:db8:1:2::a", "fe80::1");
        check(null, net.change(null, wifi, false, false), "the first path is a baseline");
        check(2, net.change(null, wifi, false, true), "back without a baseline");
        check(null, net.change(wifi, wifi, false, false), "DNS servers only");
        check(0, net.change(wifi, wifi, true, false), "a new Network on the same Wi-Fi");
        check(0, net.change(wifi, wifi, false, true), "back on the same Wi-Fi");
        TunnelNetwork.Path rotated = path("wlan0", "192.168.1.20", "2001:db8:1:2::b", "fe80::2");
        check(2, net.change(wifi, rotated, true, true), "same network, an IPv6 address rotated");
        check(2, net.change(wifi, rotated, false, false), "an address moved on the same Network");
        check(3, net.change(wifi, path("wlan0", "10.0.0.7"), true, true), "another Wi-Fi");
        check(3, net.change(wifi, path("rmnet0", "100.64.3.2", "192.0.0.4"), true, false), "to cellular");
        check(2, net.change(wifi, path("wlan1", "192.168.1.20"), false, false), "the same Network on another interface");
        System.out.println("AndroidNetwork ok");
    }
}
