// Host test using the production scheduler with a virtual clock, no Android framework.
import java.util.concurrent.CancellationException;
import org.approute.android.TrafficPolling;

public final class TrafficPollingSmoke {
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }

    private static void hour(boolean visible, boolean awake, int health, int samples) {
        var polling = new TrafficPolling();
        int[] count = new int[2];
        for (long ms = 0; ms < 3600000L;) {
            var result = polling.poll(visible, awake, () -> { count[0]++; return true; },
                    () -> ++count[1]);
            check(!result.getInactive() && result.getWarning() == null);
            check((result.getTraffic() != null) == awake);
            ms += result.getDelayMs();
        }
        check(count[0] == health && count[1] == samples);
        System.out.printf("visible=%s awake=%s health=%d traffic=%d%n", visible, awake, health, samples);
    }

    public static void main(String[] args) {
        hour(true, true, 3600, 3600);
        hour(false, true, 720, 720);
        hour(false, false, 120, 0);
        hour(true, false, 120, 0);
        var polling = new TrafficPolling();
        for (int i = 0; i < 10; i++) {
            var miss = polling.poll(true, true, () -> true, () -> { throw new IllegalStateException(); });
            check(!miss.getInactive() && miss.getTraffic() == null);
            check((miss.getWarning() != null) == (i == 0));
            check(miss.getDelayMs() == Math.min(30000L, 2000L << i));
        }
        var ok = polling.poll(true, true, () -> true, () -> "ok");
        check("ok".equals(ok.getTraffic()) && ok.getDelayMs() == 1000L);
        var unknown = polling.poll(false, false, () -> { throw new IllegalStateException(); }, () -> 1);
        check(!unknown.getInactive() && unknown.getWarning() != null);
        var dead = polling.poll(false, false, () -> false, () -> { throw new AssertionError(); });
        check(dead.getInactive());
        try {
            polling.poll(true, true, () -> true, () -> { throw new CancellationException(); });
            throw new AssertionError();
        } catch (CancellationException expected) { }
        System.out.println("PASS stats backoff, recovery, inactive tunnel, cancellation");
    }
}
