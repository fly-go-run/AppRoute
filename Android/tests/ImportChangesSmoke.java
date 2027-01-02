import java.util.Map;
import org.approute.android.ImportChanges;
import org.approute.android.Mode;
import org.approute.android.Policy;

public final class ImportChangesSmoke {
    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }

    public static void main(String[] args) {
        var current = Map.of("one", Policy.PROXY, "two", Policy.BLOCK);
        var keep = new ImportChanges(Mode.GLOBAL, current, null, null);
        check(keep.getPolicies() == null && keep.getPolicyChange() == null);
        check(keep.getMode() == Mode.GLOBAL && keep.getModeChange() == null);
        var clear = new ImportChanges(Mode.GLOBAL, current, Mode.RULE, Map.of());
        check(clear.getPolicies().isEmpty() && "2 条 → 0 条".equals(clear.getPolicyChange()));
        check(clear.getMode() == Mode.RULE && "全局 → 规则".equals(clear.getModeChange()));
        var same = new ImportChanges(Mode.RULE, current, Mode.RULE, current);
        check(same.getPolicyChange() == null && same.getModeChange() == null);
        var changed = new ImportChanges(Mode.RULE, current, Mode.RULE, Map.of("one", Policy.DIRECT, "two", Policy.BLOCK));
        check("变更 1 条".equals(changed.getPolicyChange()) && changed.getPolicies().get("one") == Policy.DIRECT);
        System.out.println("PASS Android import changes");
    }
}
