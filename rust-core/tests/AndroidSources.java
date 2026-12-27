import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import kotlin.Pair;
import kotlin.jvm.functions.Function0;
import org.json.JSONArray;
import org.json.JSONObject;

// PL2-M3: the core owns the Android subscription cache, through the actual
// Kotlin class and the host JNI library. Subscriptions live on .invalid hosts,
// so every download fails as offline; what a server would have sent is
// written into the core's sealed cache here, in its on-disk format.
public final class AndroidSources {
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
    private static void set(String name, Object value) throws Exception {
        Field field = tunnel.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(tunnel, value);
    }
    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }
    private static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    private static final String GOOD = "proxies:\n"
        + "  - {name: a1, type: socks5, server: 127.0.0.1, port: 9000}\n"
        + "  - {name: a2, type: socks5, server: 127.0.0.1, port: 9001}\n";
    private static final String OTHER = "proxies:\n  - {name: b1, type: socks5, server: 127.0.0.1, port: 9002}\n";
    private static final Map<String, String> BAD = Map.of(
        "html", "<!DOCTYPE html><html><body>Sign in</body></html>",
        "empty", "",
        "broken YAML", "proxies: [ {name: x, type: ",
        "no proxies", "port: 7890\nmode: rule\n");

    private static final byte[] KEY = new byte[32];
    private static File dir;
    // The 0.x cache by digest, and how often it was read.
    private static final Map<String, Pair<byte[], Long>> legacy = new HashMap<>();
    private static int legacyReads;
    // The 0.x cache directory is there (Kotlin: rust-sources.v1), until deleted.
    private static boolean legacyPresent;
    private static boolean legacyUnreadable;
    private static int legacyDrops;
    // The key could not be saved and read back: a fresh one in memory each start.
    private static boolean keyUnsaved;

    /** The Kotlin SourceHome: a temporary directory, a fixed key, the 0.x cache above. */
    public static final class Home implements org.approute.android.SourceHome {
        public File getDir() { return dir; }
        public org.approute.android.SourceKey key() {
            if (!keyUnsaved) return new org.approute.android.SourceKey(KEY.clone(), true);
            byte[] fresh = new byte[32];
            new SecureRandom().nextBytes(fresh);
            return new org.approute.android.SourceKey(fresh, false);
        }
        public boolean getHasLegacy() { return legacyPresent; }
        public Pair<byte[], Long> legacy(String digest) {
            legacyReads++;
            if (legacyUnreadable) throw new IllegalStateException("Keystore unavailable");
            Pair<byte[], Long> entry = legacy.get(digest);
            return entry == null ? null : new Pair<>(entry.getFirst().clone(), entry.getSecond());
        }
        public void dropLegacy() {
            legacyDrops++;
            legacy.clear();
            legacyPresent = false;
        }
        public Map<String, String> legacySelections() {
            if (choicesUnreadable) throw new IllegalStateException("Keystore unavailable");
            return legacyChoices;
        }
        public boolean getSelectionsMigrated() { return choicesMigrated; }
        public void setSelectionsMigrated(boolean value) {
            if (choicesFlagUnsaved) throw new IllegalStateException("selections flag not saved");
            choicesMigrated = value;
        }
        public void dropLegacySelections() { legacyChoices = null; }
        public Pair<java.time.LocalDate, Long> legacyToday() { return legacyToday; }
        public void dropLegacyToday() { legacyToday = null; }
    }
    // 今日代理 as the app counted it before PL2-M2.
    private static Pair<java.time.LocalDate, Long> legacyToday;
    // The Keystore-sealed choices from before PL2-M1, read once.
    private static Map<String, String> legacyChoices;
    private static boolean choicesMigrated = true;
    private static boolean choicesUnreadable;
    private static boolean choicesFlagUnsaved;

    private static String url(String id) { return "https://" + id + ".invalid/sub"; }

    private static byte[] doc(String... ids) {
        return doc(new JSONArray(), ids);
    }
    private static byte[] doc(JSONArray groups, String... ids) {
        JSONArray subs = new JSONArray();
        JSONObject secrets = new JSONObject();
        for (String id : ids) {
            subs.put(new JSONObject().put("id", id).put("name", id.toUpperCase()).put("interval", 43200));
            secrets.put(id, url(id));
        }
        return utf8(new JSONObject().put("version", 1)
            .put("profile", new JSONObject().put("version", 1).put("subscriptions", subs)
                .put("groups", groups).put("ruleSets", new JSONArray()))
            .put("secrets", secrets).put("rules", "MATCH,节点选择").toString());
    }

    private static Object mode(String name) throws Exception {
        return Class.forName("org.approute.android.Mode").getField(name).get(null);
    }

    // configure plus what open does after it with the committed document.
    private static boolean start(byte[] doc) throws Exception {
        if (!(Boolean) call("configure", doc, mode("RULE"))) return false;
        call("dropLegacySources");
        call("remember", doc, mode("RULE"));
        return true;
    }
    private static void legacyEntry(String id, String body) throws Exception {
        legacy.put(legacyDigest("subscription", id, url(id)), new Pair<>(utf8(body), System.currentTimeMillis() - 86_400_000L));
        legacyPresent = true;
    }

    private static Map<String, JSONObject> subscriptions() throws Exception {
        JSONObject snapshot = new JSONObject(new String((byte[]) call("snapshot"), StandardCharsets.UTF_8));
        JSONArray list = snapshot.getJSONArray("subscriptions");
        Map<String, JSONObject> result = new HashMap<>();
        for (int i = 0; i < list.length(); i++) result.put(list.getJSONObject(i).getString("id"), list.getJSONObject(i));
        return result;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }
    private static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) d.update(p);
        return d.digest();
    }
    private static File cacheFile(String id) throws Exception {
        return new File(dir, "subscription-" + hex(sha256(utf8(id + "\0" + url(id)))));
    }
    /** The core's sealed format: sha256(rest) || nonce || ChaCha20-Poly1305(body, aad = file name). */
    private static void cache(String id, String body, long ageMillis) throws Exception {
        File file = cacheFile(id);
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "ChaCha20"), new IvParameterSpec(nonce));
        c.updateAAD(utf8(file.getName()));
        byte[] sealed = c.doFinal(utf8(body));
        byte[] rest = ByteBuffer.allocate(12 + sealed.length).put(nonce).put(sealed).array();
        dir.mkdirs();
        Files.write(file.toPath(), ByteBuffer.allocate(32 + rest.length).put(sha256(rest)).put(rest).array());
        Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(System.currentTimeMillis() - ageMillis));
    }
    private static String opened(String id) throws Exception {
        File file = cacheFile(id);
        byte[] all = Files.readAllBytes(file.toPath());
        Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "ChaCha20"), new IvParameterSpec(all, 32, 12));
        c.updateAAD(utf8(file.getName()));
        return new String(c.doFinal(all, 44, all.length - 44), StandardCharsets.UTF_8);
    }
    // The 0.x digest: length-prefixed fields.
    private static String legacyDigest(String... fields) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        for (String f : fields) {
            byte[] raw = utf8(f);
            d.update(ByteBuffer.allocate(4).putInt(raw.length).array());
            d.update(raw);
        }
        return hex(d.digest());
    }

    private static void reset() throws Exception {
        call("dispose");
        if (dir != null) {
            File[] files = dir.listFiles();
            if (files != null) for (File f : files) if (f.isFile()) f.delete();
        }
        dir = Files.createTempDirectory("approute-android-sources").toFile();
        legacy.clear();
        legacyReads = 0;
        legacyDrops = 0;
        legacyUnreadable = false;
        legacyPresent = false;
        keyUnsaved = false;
        legacyToday = null;
    }
    // A store file the core cannot read or write.
    private static File blocked(String name) throws Exception {
        File file = new File(dir, name);
        file.mkdirs();
        Files.write(new File(file, "x").toPath(), utf8("x"));
        return file;
    }
    private static void unblock(File file) {
        for (File f : file.listFiles()) f.delete();
        file.delete();
    }

    private static String selected(String group) throws Exception {
        JSONObject snapshot = new JSONObject(new String((byte[]) call("snapshot"), StandardCharsets.UTF_8));
        if (snapshot.getJSONObject("select").getString("name").equals(group)) return snapshot.getJSONObject("select").getString("now");
        JSONArray groups = snapshot.getJSONArray("groups");
        for (int i = 0; i < groups.length(); i++) {
            if (groups.getJSONObject(i).getString("name").equals(group)) return groups.getJSONObject(i).getString("now");
        }
        return null;
    }
    // What ModuleConfig.project adds to the stored document for the engine: a module's remote rule set URL.
    private static byte[] runtime(byte[] stored) {
        JSONObject d = new JSONObject(new String(stored, StandardCharsets.UTF_8));
        d.getJSONObject("secrets").put("mod-1-1", "https://module.invalid/rules");
        return utf8(d.toString());
    }

    public static void main(String[] args) throws Exception {
        tunnel = Class.forName("org.approute.android.RustTunnel").getField("INSTANCE").get(null);
        new SecureRandom().nextBytes(KEY);
        Function0<Object> home = Home::new;
        set("sourceHome", home);
        keyRecovery();
        temporaryKeyIsolation();
        cancelOpening(false);
        cancelOpening(true);
        cancelRefresh();
        long day = 86_400_000L;

        // Cold start: a cached subscription starts, an uncached one that cannot
        // download is left out and says why.
        reset();
        cache("good", GOOD, 60_000);
        check(start(doc("good", "down")), "cold start without the offline subscription");
        byte[] proxy = (byte[]) call("cachedNode", "a1 · good");
        check(proxy != null && new JSONObject(new String(proxy, StandardCharsets.UTF_8)).getInt("port") == 9000,
              "node editor reads only the requested cached proxy");
        check(call("cachedNode", "a1 · down") == null && call("cachedNode", "missing · good") == null,
              "never substitute a different node or source");
        Map<String, JSONObject> subs = subscriptions();
        check(subs.get("good").getInt("nodes") == 2 && !subs.get("good").has("error"), "good nodes, no download");
        check(subs.get("down").getInt("nodes") == 0 && subs.get("down").getString("error").equals("download"),
            "offline subscription marked");
        // A manual refresh that cannot download changes nothing.
        check(!(Boolean) call("refresh", "down"), "failed refresh refused");
        check(subscriptions().get("good").getInt("nodes") == 2, "refused refresh keeps state");
        // Once a body is there, the next apply brings the subscription in.
        cache("down", OTHER, 0);
        check((Boolean) call("mode", mode("GLOBAL")), "apply after the body arrived");
        check(subscriptions().get("down").getInt("nodes") == 1, "subscription back");
        reset();
        check(!start(doc("down")), "offline only subscription refused");

        // An unusable cached body never reaches the core.
        for (Map.Entry<String, String> bad : BAD.entrySet()) {
            reset();
            cache("good", GOOD, 60_000);
            cache("bad", bad.getValue(), 60_000);
            check(start(doc("good", "bad")), "cold start with " + bad.getKey());
            subs = subscriptions();
            check(subs.get("good").getInt("nodes") == 2, "good nodes, " + bad.getKey());
            check(subs.get("bad").getInt("nodes") == 0 && subs.get("bad").has("error"),
                "bad subscription left out and marked, " + bad.getKey());
            reset();
            cache("bad", bad.getValue(), 60_000);
            check(!start(doc("bad")), "no node left, " + bad.getKey());
        }
        reset();
        cache("bad", OTHER, 0);
        Files.write(cacheFile("bad").toPath(), utf8("not a sealed body"));
        check(!start(doc("bad")), "corrupt cache refused");

        // A stale cache starts at once; the background timer refreshes it.
        reset();
        cache("old", OTHER, 2 * day);
        check(start(doc("old")), "stale cache start");
        JSONObject old = subscriptions().get("old");
        check(old.getInt("nodes") == 1 && !old.has("error"), "stale nodes, no download at start");
        check(Math.abs(old.getLong("updatedAt") - (System.currentTimeMillis() - 2 * day)) < 5000,
            "stale timestamp kept");

        // The 0.x cache is read into the core's sealed cache, then deleted.
        reset();
        legacyEntry("good", GOOD);
        check(start(doc("good")), "start from the 0.x cache");
        check(legacyReads == 1 && !legacyPresent && legacyDrops == 1, "read once, then deleted");
        check(subscriptions().get("good").getInt("nodes") == 2, "0.x nodes");
        byte[] raw = Files.readAllBytes(cacheFile("good").toPath());
        check(!new String(raw, StandardCharsets.ISO_8859_1).contains("proxies"), "sealed at rest");
        check(opened("good").equals(GOOD), "the same format both ways");
        check(Math.abs(cacheFile("good").lastModified() - (System.currentTimeMillis() - day)) < 5000, "its time kept");
        call("dispose");
        check(start(doc("good")) && legacyReads == 1, "not read again");
        // A 0.x entry kept for another URL is not this subscription's.
        reset();
        legacy.put(legacyDigest("subscription", "good", "https://old.invalid/sub"), new Pair<>(utf8(GOOD), System.currentTimeMillis()));
        legacyPresent = true;
        check(!start(doc("good")) && legacyPresent, "0.x entry of an older URL left out; kept while nothing starts");
        cache("good", GOOD, 0);
        check(start(doc("good")) && !legacyPresent, "and deleted with the rest once a start succeeds");
        // An entry that cannot be read leaves the whole 0.x cache for the next start.
        reset();
        legacyUnreadable = true;
        cache("good", GOOD, 0);
        legacyEntry("good", GOOD);
        check(start(doc("good")), "start while the 0.x cache cannot be read");
        check(legacyPresent && legacy.size() == 1 && legacyDrops == 0, "0.x cache kept after a read error");
        call("dispose");
        legacyUnreadable = false;
        check(start(doc("good")) && !legacyPresent, "read and deleted at the next start");
        // An earlier build may have recorded the import done while an entry could not be read: whatever it recorded,
        // the 0.x cache is read again, and what the core lacks comes in before it goes.
        reset();
        cache("other", OTHER, 0);
        legacyEntry("good", GOOD);
        check(start(doc("good", "other")) && legacyReads > 0 && !legacyPresent, "read again and deleted");
        check(opened("good").equals(GOOD) && subscriptions().get("good").getInt("nodes") == 2, "the entry it lacked");
        // A body of the core's it cannot use (damaged, another key) is replaced by the 0.x one; a usable one is kept.
        reset();
        cache("good", OTHER, 0);
        Files.write(cacheFile("good").toPath(), utf8("damaged"));
        legacyEntry("good", GOOD);
        check(start(doc("good")) && opened("good").equals(GOOD) && !legacyPresent, "damaged body replaced");
        reset();
        cache("good", OTHER, 0);
        legacyEntry("good", GOOD);
        check(start(doc("good")) && opened("good").equals(OTHER) && !legacyPresent, "usable body kept");
        // One it cannot replace (a directory in its place) fails the import: the 0.x cache stays.
        reset();
        cache("other", OTHER, 0);
        File taken = blocked(cacheFile("good").getName());
        legacyEntry("good", GOOD);
        check(start(doc("good", "other")), "start while an entry cannot be imported");
        check(legacyPresent && legacy.size() == 1 && legacyDrops == 0, "0.x cache kept after a failed import");
        call("dispose");
        unblock(taken);
        check(start(doc("good", "other")) && !legacyPresent && opened("good").equals(GOOD), "imported at the next start");
        // A candidate document's start reads its own entries only: the 0.x cache stays until it is committed. The
        // document on disk then still finds its entries after a failed commit.
        reset();
        cache("other", OTHER, 0);
        legacyEntry("good", GOOD);
        legacyEntry("old", OTHER);
        check((Boolean) call("configure", doc("good", "other"), mode("RULE")), "candidate cold start");
        call("dispose");
        check(legacyPresent && legacy.size() == 2 && legacyDrops == 0, "kept while the candidate is not committed");
        check(start(doc("good", "old")), "the document on disk");
        check(!legacyPresent && opened("good").equals(GOOD) && opened("old").equals(OTHER), "its entries, then deleted");
        // A key that is not saved still starts the core, but what it seals is lost with the run: no older copy goes.
        // The next start, under the saved key, finds those files unreadable and starts again from the older copies.
        reset();
        cache("good", GOOD, 0);
        legacyEntry("good", GOOD);
        legacyToday = new Pair<>(java.time.LocalDate.now(), 4096L);
        legacyChoices = Map.of("节点选择", "a1 · good");
        choicesMigrated = false;
        keyUnsaved = true;
        check(start(doc("good")), "started on a key held in memory");
        check(subscriptions().get("good").getInt("nodes") == 2, "the 0.x entry replaces the body it cannot open");
        check(control("{\"op\":\"trafficDays\"}").getJSONObject("today").getLong("proxy") == 4096, "older day counted");
        check(!new File(dir, "selections.v2.json").exists(), "temporary choices stay out of durable storage");
        check(legacyPresent && legacyDrops == 0 && legacyToday != null && legacyChoices != null && !choicesMigrated,
            "nothing older deleted, choices not marked saved");
        call("dispose");
        keyUnsaved = false;
        check(start(doc("good")), "started under the saved key");
        check(opened("good").equals(GOOD) && subscriptions().get("good").getInt("nodes") == 2, "body readable again");
        check(control("{\"op\":\"trafficDays\"}").getJSONObject("today").getLong("proxy") == 4096, "older day again");
        check("a1 · good".equals(selected("节点选择")), "choice again");
        // No accidental corrupt backups on recovery. Today's traffic is not sealed.
        File[] kept = dir.listFiles((d, n) -> n.startsWith("selections.v2.corrupt-"));
        check(kept != null && kept.length == 0, "temporary choices did not touch the real store");
        File[] traffic = dir.listFiles((d, n) -> n.startsWith("traffic.v1.corrupt-"));
        check(traffic != null && traffic.length == 0, "traffic read as it was");
        check(!legacyPresent && legacyToday == null && legacyChoices == null && choicesMigrated, "then deleted");
        call("dispose");
        // A fresh install has nothing to read or delete.
        reset();
        cache("good", GOOD, 0);
        check(start(doc("good")) && legacyReads == 0 && legacyDrops == 0, "fresh install reads nothing");

        // A source the new document drops keeps its cache until that document is committed: the rollback after a
        // failed commit starts offline. Committed, the cache goes.
        reset();
        cache("good", GOOD, 0);
        cache("old", OTHER, 0);
        check(start(doc("good", "old")), "start with two subscriptions");
        check(start(doc("good")), "apply without one");
        check(cacheFile("old").isFile(), "its cache kept until the document is committed");
        check(start(doc("good", "old")) && subscriptions().get("old").getInt("nodes") == 1, "rollback offline");
        check(start(doc("good")), "apply without it again");
        call("cleanSources");
        check(!cacheFile("old").isFile() && cacheFile("good").isFile(), "removed once committed");

        // A committed document without any source runs no core: the source caches go, nothing else.
        call("dispose");
        String[] others = {"selections.v2.json", "traffic.v1.json", "fakeip.v2"};
        for (String name : others) Files.write(new File(dir, name).toPath(), utf8("x"));
        call("clearSources");
        check(!cacheFile("good").isFile(), "the last source's cache removed");
        for (String name : others) check(new File(dir, name).isFile(), name + " kept");
        reset();
        System.out.println("PASS Android sources: cold start isolation, offline cache, unusable bodies, 0.x import verified and deleted after commit, saved key, cleanup after commit");
        selections();
        traffic();
        startOffline();
        freshDirectory();
    }

    private static void cancelOpening(boolean warm) throws Exception {
        reset();
        if (warm) {
            cache("good", GOOD, 0);
            check(start(doc("good")), "warm start");
        }
        try (var server = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            JSONObject d = new JSONObject(new String(doc("slow"), StandardCharsets.UTF_8));
            d.getJSONObject("secrets").put("slow", "http://127.0.0.1:" + server.getLocalPort() + "/s");
            var load = new java.util.concurrent.FutureTask<Boolean>(() -> start(utf8(d.toString())));
            new Thread(load).start();
            try (var peer = server.accept()) {
                call("stopOpening");
                check(!load.get(3, java.util.concurrent.TimeUnit.SECONDS), "stalled start not cancelled");
            } finally { call("finishedStopping"); }
            cache("good", GOOD, 0);
            check(start(doc("good")), "restart after stop");
        }
        reset();
        System.out.println("PASS Android cancel stalled source download, warm=" + warm);
    }

    private static void cancelRefresh() throws Exception {
        reset();
        try (var server = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            JSONObject d = new JSONObject(new String(doc("slow"), StandardCharsets.UTF_8));
            String url = "http://127.0.0.1:" + server.getLocalPort() + "/s";
            d.getJSONObject("secrets").put("slow", url);
            legacy.put(legacyDigest("subscription", "slow", url), new Pair<>(utf8(GOOD), System.currentTimeMillis()));
            legacyPresent = true;
            check(start(utf8(d.toString())), "cold start from cache");
            var refresh = new java.util.concurrent.FutureTask<Boolean>(() -> (Boolean) call("refresh", "slow"));
            new Thread(refresh).start();
            try (var peer = server.accept()) {
                long start = System.nanoTime();
                check(call("snapshot") != null, "poll during refresh");
                call("release");
                check(!refresh.get(4, java.util.concurrent.TimeUnit.SECONDS), "cancelled refresh failed");
                check(System.nanoTime() - start < 5_000_000_000L, "no lifecycle lock during refresh");
            }
        }
        reset();
        System.out.println("PASS Android poll and release during stalled refresh");
    }

    private static void keyRecovery() {
        var loader = org.approute.android.SourceKey.Companion;
        for (int size = 0; size < 60; ++size) {
            byte[][] disk = { new byte[size] };
            var recovered = loader.load(() -> disk[0], b -> { throw new AssertionError("short"); },
                key -> { disk[0] = java.util.Arrays.copyOf(key, 60); return kotlin.Unit.INSTANCE; });
            var reopened = loader.load(() -> disk[0], b -> java.util.Arrays.copyOf(b, 32),
                key -> { throw new AssertionError("replaced good key"); });
            check(recovered.getSaved() && reopened.getSaved()
                && java.util.Arrays.equals(recovered.getBytes(), reopened.getBytes()), "recover short envelope");
        }
        var transientKey = loader.load(() -> new byte[60], b -> { throw new IllegalStateException(); },
            key -> { throw new AssertionError("replaced temporarily unavailable key"); });
        check(!transientKey.getSaved(), "transient error uses a temporary key");
    }

    private static void temporaryKeyIsolation() throws Exception {
        reset();
        cache("good", GOOD, 0);
        check(start(doc("good")), "durable source");
        check((Boolean) call("select", "节点选择", "a2 · good"), "durable selection");
        call("dispose");
        File file = new File(dir, "selections.v2.json");
        byte[] choices = Files.readAllBytes(file.toPath());
        byte[] body = Files.readAllBytes(cacheFile("good").toPath());
        legacyEntry("good", GOOD);
        keyUnsaved = true;
        check(start(doc("good")), "temporary start");
        check((Boolean) call("select", "节点选择", "a1 · good"), "temporary selection");
        call("cleanSources");
        call("dispose");
        check(java.util.Arrays.equals(choices, Files.readAllBytes(file.toPath())), "durable selection preserved");
        check(java.util.Arrays.equals(body, Files.readAllBytes(cacheFile("good").toPath())), "durable body preserved");
        keyUnsaved = false;
        check(start(doc("good")) && "a2 · good".equals(selected("节点选择")), "durable selection recovered");
        check(dir.list((d,n) -> n.startsWith("selections.v2.corrupt-") || n.startsWith("temporary-")).length == 0,
            "no corrupt choices or scratch files");
        reset();
        System.out.println("PASS Android temporary key isolation and damaged key recovery");
    }

    private static Object get(String name) throws Exception {
        Field field = tunnel.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(tunnel);
    }

    // PL2 M4: the tunnel can see no network before its core exists. The new core starts online,
    // so it is told at once, not left online through the outage.
    private static void startOffline() throws Exception {
        reset();
        cache("good", GOOD, 0);
        call("network", false, null, false);
        check(start(doc("good")), "start while offline");
        check(!(Boolean) get("coreOnline"), "the new core was told it is offline");
        set("held", true);
        call("close");
        check((Boolean) get("online") && (Boolean) get("coreOnline"), "held core reset on close");
        set("held", false);
        call("dispose");
        check(start(doc("good")), "start while online");
        check((Boolean) get("coreOnline"), "a core started online stays so");
        reset();
        System.out.println("PASS Android network: a core started during an outage is told so");
    }

    // A fresh install with local nodes only caches nothing: the core's directory is made, private,
    // before the Fake-IP journal attaches to it.
    private static void freshDirectory() throws Exception {
        reset();
        File parent = dir;
        dir = new File(parent, "rust");
        String id = "mine";
        byte[] local = utf8(new JSONObject().put("version", 1)
            .put("profile", new JSONObject().put("version", 1).put("subscriptions", new JSONArray())
                .put("localSources", new JSONArray().put(new JSONObject().put("id", id).put("name", "Mine")))
                .put("groups", new JSONArray()).put("ruleSets", new JSONArray()))
            .put("secrets", new JSONObject().put(id, GOOD)).put("rules", "MATCH,节点选择").toString());
        check(start(local), "local nodes start");
        check(dir.isDirectory(), "directory made");
        check(Files.getPosixFilePermissions(dir.toPath())
            .equals(java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")), "private to the app");
        check(new File(dir, "fakeip.v2").isFile(), "Fake-IP journal written at attach");
        Field field = tunnel.getClass().getDeclaredField("core");
        field.setAccessible(true);
        byte[] failed = (byte[]) call("control", field.get(tunnel), utf8("{\"op\":\"persistError\"}"));
        check(failed != null && new String(failed, StandardCharsets.UTF_8).equals("false"), "journal attached");
        call("dispose");
        dir = parent;
        reset();
        System.out.println("PASS Android persistence: the core's directory is made before the journal");
    }

    private static JSONObject control(String request) throws Exception {
        Field field = tunnel.getClass().getDeclaredField("core");
        field.setAccessible(true);
        byte[] reply = (byte[]) call("control", field.get(tunnel), utf8(request));
        check(reply != null, "control " + request);
        return new JSONObject(new String(reply, StandardCharsets.UTF_8));
    }

    private static String trafficDate() throws Exception {
        return control("{\"op\":\"trafficDays\"}").getJSONObject("today").getString("date");
    }

    // PL2-M2: the core keeps today's traffic beside the source cache, by this device's zone,
    // and writes it as it stops.
    private static void traffic() throws Exception {
        reset();
        cache("good", GOOD, 0);
        check(start(doc("good")), "start for traffic");
        JSONObject days = control("{\"op\":\"trafficDays\"}");
        check(days.getJSONObject("today").getString("date").equals(java.time.LocalDate.now().toString()),
            "today in the device's zone");
        // What the Kotlin host imports: each column keeps the larger value.
        String row = "{\"date\":\"" + java.time.LocalDate.now() + "\",\"proxy\":4096}";
        control("{\"op\":\"importTraffic\",\"days\":[" + row + "]}");
        check(control("{\"op\":\"trafficDays\"}").getJSONObject("today").getLong("proxy") == 4096, "imported");
        var sample = (org.approute.android.Traffic) call("stats");
        check(sample.getToday() == 4096, "compact mobile traffic uses the same ledger");
        check(!(Boolean) call("sessionActive"), "a held core without a tunnel is inactive");
        check(call("today").equals(new org.approute.android.Today(4096, 0)), "the overview reads it without a tunnel");
        call("network", true, null, true);
        File file = new File(dir, "traffic.v1.json");
        check(file.isFile(), "written at once by the import and the network event");
        call("dispose");
        check(file.isFile(), "kept after the stop");
        check(call("today") == null, "nothing to read without a core");
        check(start(doc("good")), "restart");
        check(control("{\"op\":\"trafficDays\"}").getJSONObject("today").getLong("proxy") == 4096,
            "the day survives a restart");
        check(call("today").equals(new org.approute.android.Today(4096, 0)), "and after a restart");
        // The core keeps the offset it was given; a new zone or a summer-time switch reaches it when the host
        // next reads today's traffic. UTC+14 and UTC-12 never share a date.
        java.util.TimeZone before = java.util.TimeZone.getDefault();
        try {
            reset();
            cache("good", GOOD, 0);
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Etc/GMT-14"));
            check(start(doc("good")), "start in UTC+14");
            String east = java.time.LocalDate.now(java.time.ZoneOffset.ofHours(14)).toString();
            check(trafficDate().equals(east), "today in UTC+14");
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Etc/GMT+12"));
            check(trafficDate().equals(east), "kept until the host looks");
            call("followZone");
            check(trafficDate().equals(java.time.LocalDate.now(java.time.ZoneOffset.ofHours(-12)).toString()),
                "the new zone followed");
        } finally {
            java.util.TimeZone.setDefault(before);
        }
        // The app's own 今日代理 from before PL2-M2: kept while the core cannot write it, then imported and deleted.
        reset();
        cache("good", GOOD, 0);
        legacyToday = new Pair<>(java.time.LocalDate.now(), 8192L);
        File ledger = blocked("traffic.v1.json");
        check(start(doc("good")), "start while the traffic file cannot be written");
        check(legacyToday != null, "older day kept when the import is not written");
        call("dispose");
        unblock(ledger);
        check(start(doc("good")), "start with a writable traffic file");
        check(legacyToday == null, "older day deleted after the import");
        check(control("{\"op\":\"trafficDays\"}").getJSONObject("today").getLong("proxy") == 8192, "older day imported");
        check(new File(dir, "traffic.v1.json").isFile(), "written before the delete");
        reset();
        System.out.println("PASS Android traffic: device zone, import, older day deleted once written, written on events and stop, zone changes followed");
    }

    // PL2-M1: the core keeps the choices in the sealed store beside the sources. The older Keystore table is read
    // once; a choice whose member is missing is kept (D2); a renamed node keeps its choice, live and across a
    // restart; the profile's references to it are saved under the new name.
    private static void selections() throws Exception {
        // The stored document (config.v1); the engine runs a runtime copy of it.
        byte[][] stored = {null};
        java.util.List<JSONObject> saved = new java.util.ArrayList<>();
        kotlin.jvm.functions.Function1<kotlin.jvm.functions.Function1<byte[], byte[]>, kotlin.Unit> store = rename -> {
            byte[] next = rename.invoke(stored[0]);
            if (next != null) {
                stored[0] = next;
                saved.add(new JSONObject(new String(next, StandardCharsets.UTF_8)));
            }
            return kotlin.Unit.INSTANCE;
        };
        set("saveDocument", store);
        String select = "节点选择";

        // (a) The older table, read once at a cold start while the chosen node's subscription is offline. A table that
        // cannot be read is left for the next start, not given up.
        reset();
        legacyChoices = Map.of(select, "b1 · other", "离线组", "a1 · good");
        choicesMigrated = false;
        choicesUnreadable = true;
        cache("good", GOOD, 0);
        check(start(doc("good", "other")), "start while the older table cannot be read");
        check(!choicesMigrated && legacyChoices != null, "unreadable table left pending");
        call("dispose");
        choicesUnreadable = false;
        // A store that cannot save the choices keeps the older table too.
        File blockedChoices = blocked("selections.v2.json");
        check(start(doc("good", "other")), "start while the choices cannot be saved");
        check(!choicesMigrated && legacyChoices != null, "older table kept when not saved");
        call("dispose");
        unblock(blockedChoices);
        // Saved, but the flag that keeps the document's 0.2 choice out cannot be saved: the table stays.
        choicesFlagUnsaved = true;
        check(start(doc("good", "other")), "start while the flag cannot be saved");
        check(!choicesMigrated && legacyChoices != null, "older table kept until the flag is saved");
        call("dispose");
        choicesFlagUnsaved = false;
        check(start(doc("good", "other")), "start without the offline subscription");
        check(choicesMigrated, "older choices read once");
        check(legacyChoices == null, "older table deleted once saved");
        File file = new File(dir, "selections.v2.json");
        check(file.isFile() && !new String(Files.readAllBytes(file.toPath()), StandardCharsets.ISO_8859_1).contains("b1"),
            "saved in the sealed store");
        check(!selected(select).equals("b1 · other"), "group on its default meanwhile");
        cache("other", OTHER, 0);
        check((Boolean) call("mode", mode("GLOBAL")), "subscription back");
        check(selected(select).equals("b1 · other"), "choice applies again");
        check(((org.approute.android.Traffic) call("stats")).getExit().equals("b1 · other"),
            "compact notification uses the live selection");

        // (b) A live apply renames the chosen node (same server and port); a group of the profile names it too.
        JSONArray groups = new JSONArray().put(new JSONObject().put("name", "mine").put("type", "select")
            .put("members", new JSONArray().put("a1 · good").put("DIRECT")).put("initial", "a1 · good"));
        stored[0] = doc(groups, "good", "other");
        check(start(runtime(stored[0])), "profile group");
        check((Boolean) call("select", select, "a1 · good"), "choose a1");
        check(!(Boolean) call("select", select, "nothing · good"), "unknown member refused");
        cache("good", GOOD.replace("name: a1,", "name: a1-renamed,"), 0);
        check((Boolean) call("mode", mode("GLOBAL")), "apply with the renamed node");
        check(selected(select).equals("a1-renamed · good"), "core follows the rename");
        check(((org.approute.android.Traffic) call("stats")).getExit().equals("a1-renamed · good"),
            "compact notification follows the rename");
        JSONObject last = saved.get(saved.size() - 1).getJSONObject("profile").getJSONArray("groups").getJSONObject(0);
        check(last.getString("initial").equals("a1-renamed · good")
            && last.getJSONArray("members").getString(0).equals("a1-renamed · good"), "profile saved with the new name");
        check(!saved.get(saved.size() - 1).getJSONObject("secrets").has("mod-1-1"), "the stored document saved, not the runtime copy");

        // (c) Renamed again while off: the next start follows it by the saved endpoint.
        call("dispose");
        cache("good", GOOD.replace("name: a1,", "name: a1-cold,"), 0);
        check(start(doc("good", "other")), "restart");
        check(selected(select).equals("a1-cold · good"), "cold start follows the rename");

        // (d) Renamed while off (or by the core's own refresh) and the stored document still names the old node: the start
        // follows it in the profile's group before the group is built, and saves the stored document.
        call("dispose");
        cache("good", GOOD, 0);
        stored[0] = doc(groups, "good", "other");
        check(start(runtime(stored[0])), "start with a1");
        call("dispose");
        cache("good", GOOD.replace("name: a1,", "name: a1-off,"), 0);
        int before = saved.size();
        check(start(runtime(stored[0])), "start after a rename while off");
        check("a1-off · good".equals(selected("mine")), "group keeps the renamed node");
        last = saved.get(saved.size() - 1).getJSONObject("profile").getJSONArray("groups").getJSONObject(0);
        check(saved.size() == before + 1 && last.getString("initial").equals("a1-off · good"), "stored document saved with it");
        call("dispose");
        legacyChoices = null;
        choicesMigrated = true;
        reset();
        // Migrated by the build that kept it: deleted at the next start.
        reset();
        cache("good", GOOD, 0);
        legacyChoices = Map.of(select, "a1 · good");
        check(start(doc("good")) && legacyChoices == null, "kept older table deleted");
        call("dispose");
        reset();
        System.out.println("PASS Android selections: older table read once and deleted once saved, missing member kept, renames followed and saved");
    }
}
