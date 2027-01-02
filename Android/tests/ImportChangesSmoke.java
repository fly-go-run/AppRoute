import java.util.Map;
import top.recodex.rabbo.ImportChanges;
import top.recodex.rabbo.Mode;
import top.recodex.rabbo.Policy;
import top.recodex.rabbo.PolicyChange;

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
        check(clear.getPolicies().isEmpty() && clear.getPolicyChange().equals(new PolicyChange(2, 0, 0)));
        check(clear.getMode() == Mode.RULE && clear.getModeChange().equals(new kotlin.Pair<>(Mode.GLOBAL, Mode.RULE)));
        var same = new ImportChanges(Mode.RULE, current, Mode.RULE, current);
        check(same.getPolicyChange() == null && same.getModeChange() == null);
        var changed = new ImportChanges(Mode.RULE, current, Mode.RULE, Map.of("one", Policy.DIRECT, "two", Policy.BLOCK));
        check(changed.getPolicyChange().equals(new PolicyChange(2, 2, 1)) && changed.getPolicies().get("one") == Policy.DIRECT);
        System.out.println("PASS Android import changes");
    }
}
