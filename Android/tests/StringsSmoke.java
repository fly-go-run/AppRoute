// The app's texts: English in res/values, Chinese in res/values-zh (docs/specs/EN1-english-interface.md). Run from Android/.
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;

public final class StringsSmoke {
    private static final Pattern ARGUMENT = Pattern.compile("%(?:\\d+\\$)?[-#+ 0,(]*\\d*(?:\\.\\d+)?[a-zA-Z%]");
    private static final Pattern HAN = Pattern.compile("\\p{IsHan}");
    private static final Pattern LITERAL = Pattern.compile("\"((?:[^\"\\\\\\n]|\\\\.)*)\"");
    private static final List<String> problems = new ArrayList<>();

    /** Every text by its resource; a plural's quantities under `name/quantity`. */
    private static Map<String, String> read(String folder) throws Exception {
        var found = new TreeMap<String, String>();
        var nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(Path.of("app/src/main/res", folder, "strings.xml").toFile()).getDocumentElement().getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            if (!(nodes.item(i) instanceof Element e)) continue;
            String name = e.getTagName() + " " + e.getAttribute("name");
            var items = e.getElementsByTagName("item");
            if (items.getLength() == 0) put(found, name, e.getTextContent());
            for (int j = 0; j < items.getLength(); j++) {
                var item = (Element) items.item(j);
                put(found, name + "/" + item.getAttribute("quantity"), item.getTextContent());
            }
        }
        return found;
    }

    private static void put(Map<String, String> found, String name, String text) {
        if (found.put(name, text) != null) problems.add("twice: " + name);
        if (text.isEmpty()) problems.add("empty: " + name);
    }

    private static TreeSet<String> arguments(String text) {
        var found = new TreeSet<String>();
        var m = ARGUMENT.matcher(text);
        while (m.find()) if (!m.group().equals("%%")) found.add(m.group());
        return found;
    }

    public static void main(String[] args) throws Exception {
        var english = read("values");
        var chinese = read("values-zh");
        for (var e : english.entrySet()) {
            String name = e.getKey();
            if (HAN.matcher(e.getValue()).find()) problems.add("Chinese in res/values: " + name);
            // Chinese has one plural form, English two.
            String other = chinese.get(name.replaceFirst("/one$", "/other"));
            if (other == null) problems.add("no Chinese: " + name);
            else if (!arguments(other).equals(arguments(e.getValue()))) problems.add("format arguments differ: " + name);
            if (name.endsWith("/other") && !english.containsKey(name.replaceFirst("/other$", "/one"))) problems.add("no singular: " + name);
        }
        for (String name : chinese.keySet()) if (!english.containsKey(name)) problems.add("no English: " + name);

        // A Chinese literal in the code is a text that misses its resource. Stored names live in the two files left out;
        // `// region Demo` holds the screenshots' sample data.
        try (var files = Files.list(Path.of("app/src/main/java/top/recodex/rabbo"))) {
            for (Path file : files.sorted().toList()) {
                String source = Files.readString(file);
                if (List.of("ProxyDefaults.kt", "Words.kt").contains(file.getFileName().toString())) continue;
                source = source.replaceAll("(?s)// region Demo.*?// endregion", "").replaceAll("(?s)/\\*.*?\\*/", "")
                    .replaceAll("(?m)(^|\\s)//.*$", "");
                var m = LITERAL.matcher(source);
                while (m.find()) if (HAN.matcher(m.group(1)).find()) problems.add(file.getFileName() + ": " + m.group());
            }
        }
        if (!problems.isEmpty()) throw new AssertionError(String.join("\n", problems));
        System.out.println("PASS " + english.size() + " texts in both languages");
    }
}
