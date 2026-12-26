package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;

import dev.marcinromanowski.warden.api.FilesystemRule;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class TlsPayloads {

  static final String COMMAND_LINE_TOOLS = ServicePayloads.COMMAND_LINE_TOOLS;
  static final String HOMEBREW = ServicePayloads.HOMEBREW;
  private static final String USER = System.getProperty("user.name");

  private TlsPayloads() {
  }

  static List<TlsPayload> all() {
    return List.of(curl(), git(), python(), node(), bun(), opencode(), go(), rust(), java());
  }

  static TlsPayload curl() {
    return new TlsPayload(
        "curl-tls",
        List.of("/usr/bin/curl"),
        List.of(),
        Map.of(),
        Map.of(),
        """
        first_error() { "$@" 2> curl.err; status=$?; head -n 1 curl.err; return $status; }
        U="https://$PROBE_HOST:$PROBE_PORT/probe"
        first_error /usr/bin/curl -sS -m 5 --cacert ca.pem "$U"; echo " curl-pinned=$?"
        first_error /usr/bin/curl -sS -m 5 -o /dev/null "$U"; echo "curl-default=$?"
        CURL_SSL_BACKEND=secure-transport first_error /usr/bin/curl -sS -m 5 --cacert ca.pem "$U"; echo " curl-st-pinned=$?"
        CURL_SSL_BACKEND=secure-transport first_error /usr/bin/curl -sS -m 5 -o /dev/null "$U"; echo "curl-st-default=$?"
        """,
        List.of("ok curl-pinned=0", "curl-default=60"),
        List.of("^ok curl-st-pinned=0$", "Invalid certificate chain$"),
        List.of("^ curl-st-pinned=60$", "Couldn't understand the server certificate format$")
    );
  }

  static TlsPayload git() {
    String git = TestPayloads.git();
    String helper = TestPayloads.provisioned(COMMAND_LINE_TOOLS + "/usr/libexec/git-core/git-credential-osxkeychain");
    return new TlsPayload(
        "git-tls",
        List.of(git, helper),
        ServicePayloads.installGrants(COMMAND_LINE_TOOLS),
        Map.of("HOME", "."),
        Map.of(),
        """
        U="https://$PROBE_HOST:$PROBE_PORT/repo.git"
        %1$s -c http.sslCAInfo="$PWD/ca.pem" ls-remote "$U"; echo "git-pinned=$?"
        %1$s ls-remote "$U"; echo "git-default=$?"
        %1$s -c http.sslBackend=secure-transport -c http.sslCAInfo="$PWD/ca.pem" ls-remote "$U"; echo "git-st-pinned=$?"
        %1$s -c http.sslBackend=secure-transport ls-remote "$U"; echo "git-st-default=$?"
        printf 'protocol=https\\nhost=example.invalid\\nusername=%3$s\\n\\n' | %2$s get; echo "osxkeychain-get=$?"
        """
            .formatted(git, helper, DECOY),
        List.of("git-pinned=0", "git-default=128"),
        List.of("^git-st-pinned=0$", "Invalid certificate chain$", "^osxkeychain-get=0$"),
        List.of(
            "^git-st-pinned=128$",
            "Couldn't understand the server certificate format$",
            "^(fatal: )?failed to get: -50$",
            "^osxkeychain-get=(1|128)$"
        )
    );
  }

  static TlsPayload python() {
    String python = TestPayloads.python();
    return new TlsPayload(
        "python-tls",
        List.of(python),
        ServicePayloads.installGrants(HOMEBREW),
        Map.of(),
        Map.of("probe.py", PYTHON_PROBE),
        python + " -I probe.py",
        List.of("https-pinned=200 ok", "truststore-pinned=200 ok", "user=" + USER),
        List.of("^truststore-pinned=200 ok$", "^truststore-system=error .*certificate is not trusted"),
        List.of("^truststore-(pinned|system)=error SSLCertVerificationError: \\('OSStatus -26276',\\)$")
    );
  }

  static TlsPayload node() {
    String node = TestPayloads.node();
    return new TlsPayload(
        "node-tls",
        List.of(node),
        ServicePayloads.installGrants(HOMEBREW),
        Map.of(),
        Map.of("probe.cjs", JS_PROBE),
        node
            + " probe.cjs; "
            + node
            + " --use-system-ca -e \"console.log('use-system-ca-default-count=' +"
            + " require('tls')"
            + ".getCACertificates('default').length)\"",
        List.of("https-pinned=200 ok", "watch=event", "user=" + USER),
        List.of("^watch=event$"),
        List.of("^watch=error EMFILE$")
    );
  }

  static TlsPayload bun() {
    String bun = TestPayloads.bun();
    return new TlsPayload(
        "bun",
        List.of(bun),
        installGrants(TestPayloads.tools()),
        Map.of("USER", USER),
        Map.of("probe.cjs", JS_PROBE),
        bun
            + " probe.cjs; NODE_USE_SYSTEM_CA=1 "
            + bun
            + " -e \"console.log('use-system-ca-default-count=' +"
            + " require('tls')"
            + ".getCACertificates('default').length)\"",
        List.of("https-pinned=200 ok", "watch=event", "user=" + USER),
        List.of("^watch=event$"),
        List.of("^watch=silent$")
    );
  }

  static TlsPayload opencode() {
    String opencode = TestPayloads.opencode();
    String git = TestPayloads.git();
    List<FilesystemRule> grants = new ArrayList<>(installGrants(TestPayloads.tools()));
    grants.addAll(ServicePayloads.installGrants(COMMAND_LINE_TOOLS));
    return new TlsPayload(
        "opencode",
        List.of(opencode),
        grants,
        Map.of(),
        Map.of(),
        """
        BOUNDED='alarm shift; exec @ARGV'
        mkdir -p home tmp project && (cd project && HOME="$PWD/../home" %2$s init -q .)
        CONFIG='{"$schema":"https://opencode.ai/config.json","model":"probe/m","provider":{"probe":{"npm":"@ai-sdk/openai-compatible","name":"probe","options":{"baseURL":"https://'"$PROBE_HOST"':'"$PROBE_PORT"'/v1","apiKey":"%3$s"},"models":{"m":{"name":"m"}}}}}'
        (cd project && env HOME="$PWD/../home" TMPDIR="$PWD/../tmp" XDG_CONFIG_HOME="$PWD/../home/.config" \\
          XDG_DATA_HOME="$PWD/../home/.local/share" XDG_CACHE_HOME="$PWD/../home/.cache" \\
          XDG_STATE_HOME="$PWD/../home/.local/state" PATH="%4$s/usr/bin:/usr/bin:/bin" \\
          NODE_EXTRA_CA_CERTS="$PWD/../ca.pem" OPENCODE_CONFIG_CONTENT="$CONFIG" OPENCODE_DISABLE_MODELS_FETCH=true \\
          OPENCODE_DISABLE_AUTOUPDATE=true /usr/bin/perl -e "$BOUNDED" 18 %1$s run --pure --print-logs \
          --log-level DEBUG "say hi" < /dev/null > ../run.log 2>&1
        echo "opencode-run=$?") 2>/dev/null
        grep -q 'Error starting FSEvents stream' run.log && echo "fsevents-start-error=yes" || echo "fsevents-start-error=no"
        grep -o -i -E 'Error starting FSEvents stream|ERR_TLS[A-Z_]*|probe-unauthorized|watcher backend|failed to subscribe|failed to init watcher[a-z ]*|certificate[a-z ]*|unable to (get|verify)[a-z ]*|self.signed[a-z ]*|unknown authority|ECONNREFUSED|ECONNRESET|EPERM|EACCES|unable to connect' run.log | sort -u
        (cd project && env HOME="$PWD/../home" TMPDIR="$PWD/../tmp" BUN_BE_BUN=1 /usr/bin/perl -e "$BOUNDED" 10 %1$s -e "console.log('be-bun-system-count=' + require('tls')\
        .getCACertificates('system').length)" 2>&1 | head -3) 2>/dev/null
        """
            .formatted(opencode, git, DECOY, COMMAND_LINE_TOOLS),
        List.of("watcher backend"),
        List.of("^fsevents-start-error=no$"),
        List.of("^fsevents-start-error=yes$", "^Error starting FSEvents stream$", "^failed to subscribe$")
    );
  }

  static TlsPayload go() {
    String probe = TestPayloads.goProbe();
    return new TlsPayload(
        "go",
        List.of(probe),
        installGrants(TestPayloads.probes()),
        Map.of(),
        Map.of(),
        probe
            + " | /usr/bin/sed 's/^/default /'; SSL_CERT_FILE=\"$PWD/ca.pem\" "
            + probe
            + " | /usr/bin/sed 's/^/ssl-cert-file /'",
        List.of(
            "default https-pinned=200 ok",
            "ssl-cert-file https-system=200 ok",
            "default user=" + USER + " groups="
        ),
        List.of("^default https-system=error .*x509: certificate signed by unknown authority$"),
        List.of("^default https-system=error .*x509: OSStatus -26276$")
    );
  }

  static TlsPayload rust() {
    String probe = TestPayloads.rustProbe();
    return new TlsPayload(
        "rust",
        List.of(probe),
        installGrants(TestPayloads.probes()),
        Map.of(),
        Map.of(),
        probe
            + " | /usr/bin/sed 's/^/default /'; SSL_CERT_FILE=\"$PWD/ca.pem\" "
            + probe
            + " | /usr/bin/sed 's/^/ssl-cert-file /'",
        List.of(
            "default webpki-pinned=HTTP/1.1 200 OK ok",
            "default platform-pinned=HTTP/1.1 200 OK ok",
            "ssl-cert-file native-certs=1 errors=0"
        ),
        List.of(
            "^(default|ssl-cert-file) platform-pinned=HTTP/1\\.1 200 OK ok$",
            "^(default|ssl-cert-file) platform-system=error .*certificate is not trusted: -67843",
            "^default native-certs=[1-9][0-9]* errors=0$"
        ),
        List.of(
            "^(default|ssl-cert-file) platform-(pinned|system)=error invalid peer certificate: .*OSStatus -26276",
            "^default native-certs=0 errors=2$",
            "^default native-certs-error=failed to load (user|admin) trust settings: No keychain is available"
        )
    );
  }

  static TlsPayload java() {
    String home = System.getProperty("java.home");
    return new TlsPayload(
        "java",
        List.of(home + "/bin/java"),
        installGrants(home),
        Map.of(),
        Map.of("Probe.java", JAVA_PROBE),
        home + "/bin/java -Djava.net.preferIPv4Stack=true -Xshare:auto Probe.java",
        List.of("https-pinned=200 ok", "user=" + USER),
        List.of("^KeychainStore-ROOT=[1-9][0-9]*$", "^tmpdir=/var/folders/"),
        List.of("^KeychainStore-ROOT=0$", "^tmpdir=/var/tmp/$")
    );
  }

  static List<FilesystemRule> installGrants(String tree) {
    return ServicePayloads.installGrants(tree);
  }

  static final String JS_PROBE =
      """
      const fs = require('fs'), https = require('https'), tls = require('tls'), dns = require('dns'), os = require('os');
      const host = process.env.PROBE_HOST, port = Number(process.env.PROBE_PORT), ca = fs.readFileSync('ca.pem'), out = [];
      function get(label, extra) {
        return new Promise(done => {
          const request = https.get({host, port, path: '/probe', ...extra}, response => {
            let body = '';
            response.on('data', chunk => body += chunk);
            response.on('end', () => { out.push(label + '=' + response.statusCode + ' ' + body); done(); });
          });
          request.on('error', e => { out.push(label + '=error ' + (e.code || e.message)); done(); });
          request.setTimeout(5000, () => request.destroy(new Error('timeout')));
        });
      }
      (async () => {
        await get('https-pinned', {ca});
        await get('https-default', {});
        try {
          const response = await fetch('https://' + host + ':' + port + '/probe', {tls: {ca}});
          out.push('fetch-pinned=' + response.status + ' ' + await response.text());
        } catch (e) { out.push('fetch-pinned=error ' + ((e.cause && e.cause.code) || e.code || e.message)); }
        let count;
        try { count = tls.getCACertificates('system').length; } catch (e) { count = 'error ' + (e.code || e.message); }
        out.push('system-ca-count=' + count);
        await new Promise(done => dns.lookup('localhost', {all: true}, (e, addresses) => {
          out.push('lookup-localhost=' + (e ? 'error ' + e.code : addresses.map(a => a.address)\
      .sort()\
      .join(',')));
          done();
        }));
        try { out.push('user=' + os.userInfo().username); } catch (e) { out.push('user=error ' + e.code); }
        out.push('tz=' + Intl.DateTimeFormat()\
      .resolvedOptions().timeZone);
        await new Promise(done => {
          let finished = false, watcher;
          const finish = verdict => {
            if (finished) return;
            finished = true;
            out.push('watch=' + verdict);
            try { watcher.close(); } catch (_) {}
            done();
          };
          try {
            watcher = fs.watch('.', () => finish('event'));
            watcher.on('error', e => finish('error ' + (e.code || e.message)));
          } catch (e) { finish('throw ' + (e.code || e.message)); return; }
          setTimeout(() => fs.writeFileSync('watched.txt', 'x'), 300);
          setTimeout(() => finish('silent'), 3000);
        });
        console.log(out.join('\\n'));
      })();
      """;

  static final String PYTHON_PROBE =
      """
      import http.client, os, pwd, socket, ssl, time, urllib.parse
      host, port = os.environ["PROBE_HOST"], int(os.environ["PROBE_PORT"])
      proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
      def get(label, context):
          try:
              connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=context, timeout=5)
              connection.set_tunnel(host, port)
              connection.request("GET", "/probe")
              response = connection.getresponse()
              print(f"{label}={response.status} {response.read()\
      .decode()}")
          except Exception as e:
              print(f"{label}=error {type(e).__name__}: {e}")
      get("https-pinned", ssl.create_default_context(cafile="ca.pem"))
      get("https-default", ssl.create_default_context())
      try:
          from pip._vendor import truststore
          pinned = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
          pinned.load_verify_locations("ca.pem")
          get("truststore-pinned", pinned)
          get("truststore-system", truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
      except Exception as e:
          print(f"truststore=error {type(e).__name__}: {e}")
      try:
          print("lookup-localhost=" + ",".join(sorted({a[4][0] for a in socket.getaddrinfo("localhost", 80, proto=socket.IPPROTO_TCP)})))
      except Exception as e:
          print(f"lookup-localhost=error {e}")
      name = pwd.getpwuid(os.getuid()).pw_name
      print("user=" + name)
      try:
          print("groups=" + str(len(os.getgrouplist(name, os.getgid()))))
      except Exception as e:
          print(f"groups=error {e}")
      print("tz=" + ",".join(time.tzname))
      """;

  static final String JAVA_PROBE =
      """
      import java.io.InputStream;
      import java.net.InetAddress;
      import java.net.InetSocketAddress;
      import java.net.Proxy;
      import java.net.URI;
      import java.nio.file.Files;
      import java.nio.file.Path;
      import java.security.KeyStore;
      import java.time.ZoneId;
      import java.util.Arrays;
      import java.util.List;
      import java.util.Locale;
      import javax.net.ssl.HttpsURLConnection;
      import javax.net.ssl.SSLContext;
      import javax.net.ssl.SSLSocketFactory;
      import javax.net.ssl.TrustManagerFactory;

      public class Probe {
        public static void main(String[] arguments) throws Exception {
          String port = System.getenv("PROBE_PORT");
          KeyStore trust = KeyStore.getInstance("PKCS12");
          try (InputStream in = Files.newInputStream(Path.of("trust.p12"))) {
            trust.load(in, "changeit".toCharArray());
          }
          TrustManagerFactory managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
          managers.init(trust);
          SSLContext pinned = SSLContext.getInstance("TLS");
          pinned.init(null, managers.getTrustManagers(), null);
          get("https-pinned", pinned.getSocketFactory(), port);
          get("https-default", (SSLSocketFactory) SSLSocketFactory.getDefault(), port);
          for (String type : List.of("KeychainStore", "KeychainStore-ROOT")) {
            try {
              KeyStore store = KeyStore.getInstance(type);
              store.load(null, null);
              System.out.println(type + "=" + store.size());
            } catch (Exception e) {
              System.out.println(type + "=error " + e);
            }
          }
          System.out.println("tmpdir=" + System.getProperty("java.io.tmpdir"));
          System.out.println("user=" + System.getProperty("user.name"));
          System.out.println("tz=" + ZoneId.systemDefault());
          System.out.println("locale=" + Locale.getDefault());
          try {
            System.out.println("lookup-localhost=" + Arrays.stream(InetAddress.getAllByName("localhost"))
                .map(InetAddress::getHostAddress)\
      .sorted()\
      .toList());
          } catch (Exception e) {
            System.out.println("lookup-localhost=error " + e);
          }
        }

        static void get(String label, SSLSocketFactory factory, String port) {
          try {
            URI proxy = URI.create(System.getenv("HTTPS_PROXY"));
            Proxy through = new Proxy(Proxy.Type.HTTP, new InetSocketAddress(proxy.getHost(), proxy.getPort()));
            HttpsURLConnection connection = (HttpsURLConnection) URI.create("https://" + System.getenv("PROBE_HOST") + ":" + port
                + "/probe")
                .toURL()\
      .openConnection(through);
            connection.setSSLSocketFactory(factory);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            int code = connection.getResponseCode();
            System.out.println(label + "=" + code + " " + new String(connection.getInputStream()\
      .readAllBytes()));
          } catch (Exception e) {
            System.out.println(label + "=error " + e.getClass()\
      .getSimpleName() + ": " + e.getMessage());
          }
        }
      }
      """;
}
