import java.net.URI;
import javax.net.ssl.HttpsURLConnection;

// Run under the shell UID, outside the VpnService's excluded app UID.
public final class AndroidVpnProbe {
    public static void main(String[] args) throws Exception {
        HttpsURLConnection c = (HttpsURLConnection)URI.create("https://www.apple.com/library/test/success.html").toURL().openConnection();
        c.setInstanceFollowRedirects(false);
        c.setUseCaches(false);
        c.setConnectTimeout(6000);
        c.setReadTimeout(6000);
        try {
            int code = c.getResponseCode();
            int count = 0;
            try (java.io.InputStream stream = c.getInputStream()) {
                while (stream.read() != -1 && count < 4096) count++;
            }
            System.out.println("External UID TLS " + code + " bytes=" + count);
        } finally { c.disconnect(); }
    }
}
