package dev.marcinromanowski.warden.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

final class TlsProbeServer implements AutoCloseable {

  static final String PASSWORD = "changeit";
  static final String PORT_FILE = "tls-port";
  static final String READY_FILE = "tls-ready";
  private static final Duration PORT_WAIT = Duration.ofSeconds(20);

  private final Thread starter;
  private final AtomicReference<SSLServerSocket> socket = new AtomicReference<>();
  private final AtomicReference<String> port = new AtomicReference<>();

  private TlsProbeServer(Path workspace, Path serverKeyStore) {
    starter =
        Thread.ofVirtual().start(() -> startWhenTheChildNamesItsPort(workspace, serverKeyStore));
  }

  private TlsProbeServer(Path serverKeyStore) throws IOException {
    SSLServerSocket server;
    try {
      server = open(serverKeyStore, 0);
    } catch (java.security.GeneralSecurityException failure) {
      throw new IOException("could not create the TLS probe server", failure);
    }
    socket.set(server);
    port.set(Integer.toString(server.getLocalPort()));
    starter = Thread.ofVirtual().start(() -> accept(server));
  }

  record Credentials(Path caPem, Path caDer, Path leafDer, Path serverKeyStore, Path trustStore) {

    void copyInto(Path workspace) throws IOException {
      Files.copy(caPem, workspace.resolve("ca.pem"));
      Files.copy(caDer, workspace.resolve("ca.der"));
      Files.copy(leafDer, workspace.resolve("leaf.der"));
      Files.copy(trustStore, workspace.resolve("trust.p12"));
    }
  }

  static Credentials issue(Path directory) throws IOException {
    return issue(directory, Optional.empty());
  }

  static Credentials issue(Path directory, String metadataBaseUrl) throws IOException {
    return issue(directory, Optional.of(metadataBaseUrl));
  }

  private static Credentials issue(Path directory, Optional<String> metadataBaseUrl)
      throws IOException {
    String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
    Path ca = directory.resolve("ca.p12");
    Path server = directory.resolve("server.p12");
    Path trust = directory.resolve("trust.p12");
    Path caPem = directory.resolve("ca.pem");
    Path caDer = directory.resolve("ca.der");
    Path leafDer = directory.resolve("leaf.der");
    Path request = directory.resolve("server.csr");
    Path signed = directory.resolve("server.pem");
    keytool(
        keytool,
        "-genkeypair",
        "-alias",
        "ca",
        "-keyalg",
        "EC",
        "-groupname",
        "secp256r1",
        "-dname",
        "CN=warden payload probe CA",
        "-validity",
        "2",
        "-ext",
        "bc:c=ca:true",
        "-ext",
        "ku:c=keyCertSign,cRLSign",
        "-keystore",
        ca.toString(),
        "-storetype",
        "PKCS12",
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-exportcert",
        "-rfc",
        "-alias",
        "ca",
        "-file",
        caPem.toString(),
        "-keystore",
        ca.toString(),
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-exportcert",
        "-alias",
        "ca",
        "-file",
        caDer.toString(),
        "-keystore",
        ca.toString(),
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-genkeypair",
        "-alias",
        "server",
        "-keyalg",
        "EC",
        "-groupname",
        "secp256r1",
        "-dname",
        "CN=localhost",
        "-validity",
        "2",
        "-keystore",
        server.toString(),
        "-storetype",
        "PKCS12",
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-certreq",
        "-alias",
        "server",
        "-file",
        request.toString(),
        "-keystore",
        server.toString(),
        "-storepass",
        PASSWORD);
    List<String> signing =
        new java.util.ArrayList<>(
            List.of(
                keytool,
                "-gencert",
                "-rfc",
                "-alias",
                "ca",
                "-infile",
                request.toString(),
                "-outfile",
                signed.toString(),
                "-validity",
                "2",
                "-ext",
                "san=dns:localhost,ip:0:0:0:0:0:0:0:1,ip:127.0.0.1",
                "-ext",
                "eku=serverAuth",
                "-ext",
                "ku:c=digitalSignature",
                "-ext",
                "bc=ca:false"));
    metadataBaseUrl.ifPresent(
        base ->
            signing.addAll(
                List.of(
                    "-ext", "AIA=caIssuers:URI:" + base + "/issuer,ocsp:URI:" + base + "/ocsp",
                    "-ext", "CRLDistributionPoints=URI:" + base + "/crl")));
    signing.addAll(List.of("-keystore", ca.toString(), "-storepass", PASSWORD));
    keytool(signing.toArray(String[]::new));
    keytool(
        keytool,
        "-importcert",
        "-noprompt",
        "-alias",
        "ca",
        "-file",
        caPem.toString(),
        "-keystore",
        server.toString(),
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-importcert",
        "-noprompt",
        "-alias",
        "server",
        "-file",
        signed.toString(),
        "-keystore",
        server.toString(),
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-exportcert",
        "-alias",
        "server",
        "-file",
        leafDer.toString(),
        "-keystore",
        server.toString(),
        "-storepass",
        PASSWORD);
    keytool(
        keytool,
        "-importcert",
        "-noprompt",
        "-alias",
        "ca",
        "-file",
        caPem.toString(),
        "-keystore",
        trust.toString(),
        "-storetype",
        "PKCS12",
        "-storepass",
        PASSWORD);
    return new Credentials(caPem, caDer, leafDer, server, trust);
  }

  private static void keytool(String... command) throws IOException {
    SandboxExecResult result = TestProcesses.run(List.of(command));
    if (result.exitCode() != 0) {
      throw new AssertionError("keytool exited " + result.exitCode() + ": " + result.output());
    }
  }

  static TlsProbeServer awaitingThePortIn(Path workspace, Credentials credentials) {
    return new TlsProbeServer(workspace, credentials.serverKeyStore());
  }

  static TlsProbeServer listening(Credentials credentials) throws IOException {
    return new TlsProbeServer(credentials.serverKeyStore());
  }

  Optional<String> port() {
    return Optional.ofNullable(port.get());
  }

  private void startWhenTheChildNamesItsPort(Path workspace, Path serverKeyStore) {
    Path portFile = workspace.resolve(PORT_FILE);
    Instant deadline = Instant.now().plus(PORT_WAIT);
    try {
      while (!Files.exists(portFile) || Files.readString(portFile).isBlank()) {
        if (Instant.now().isAfter(deadline)) {
          return;
        }
        Thread.sleep(50);
      }
      String named = Files.readString(portFile).trim();
      port.set(named);
      String readiness;
      try {
        SSLServerSocket server = open(serverKeyStore, Integer.parseInt(named));
        socket.set(server);
        Thread.ofVirtual().start(() -> accept(server));
        readiness = "listening";
      } catch (IOException | RuntimeException | java.security.GeneralSecurityException refused) {
        readiness = "bind-failed " + refused;
      }
      Files.writeString(workspace.resolve(READY_FILE), readiness + "\n");
    } catch (IOException _) {
      return;
    } catch (InterruptedException _) {
      Thread.currentThread().interrupt();
    }
  }

  private static SSLServerSocket open(Path serverKeyStore, int port)
      throws IOException, java.security.GeneralSecurityException {
    KeyStore keys = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(serverKeyStore)) {
      keys.load(in, PASSWORD.toCharArray());
    }
    KeyManagerFactory managers =
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    managers.init(keys, PASSWORD.toCharArray());
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(managers.getKeyManagers(), null, null);
    SSLServerSocket server =
        (SSLServerSocket) context.getServerSocketFactory().createServerSocket();
    server.bind(new InetSocketAddress(InetAddress.getByName("::1"), port), 50);
    return server;
  }

  private static void accept(SSLServerSocket server) {
    while (!server.isClosed()) {
      try {
        Socket accepted = server.accept();
        Thread.ofVirtual().start(() -> answer(accepted));
      } catch (IOException _) {
        if (server.isClosed()) {
          return;
        }
      }
    }
  }

  private static void answer(Socket accepted) {
    try (accepted) {
      accepted.setSoTimeout(5000);
      InputStream in = accepted.getInputStream();
      String head = readHead(in);
      int length = contentLength(head);
      in.readNBytes(length);
      String requestLine = head.lines().findFirst().orElse("");
      OutputStream out = accepted.getOutputStream();
      if (requestLine.contains(" /v1/")) {
        byte[] body =
            "{\"error\":{\"message\":\"probe-unauthorized\",\"type\":\"invalid_request_error\"}}"
                .getBytes(StandardCharsets.UTF_8);
        out.write(
            ("HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: "
                    + body.length
                    + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.write(body);
      } else {
        out.write(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                .getBytes(StandardCharsets.US_ASCII));
      }
      out.flush();
    } catch (IOException _) {
      return;
    }
  }

  private static String readHead(InputStream in) throws IOException {
    ByteArrayOutputStream head = new ByteArrayOutputStream();
    int matched = 0;
    byte[] terminator = {'\r', '\n', '\r', '\n'};
    while (matched < terminator.length) {
      int read = in.read();
      if (read < 0) {
        break;
      }
      head.write(read);
      matched = read == terminator[matched] ? matched + 1 : (read == '\r' ? 1 : 0);
    }
    return head.toString(StandardCharsets.ISO_8859_1);
  }

  private static int contentLength(String head) {
    return head.lines()
        .filter(line -> line.toLowerCase(Locale.ROOT).startsWith("content-length:"))
        .map(line -> Integer.parseInt(line.substring(line.indexOf(':') + 1).trim()))
        .findFirst()
        .orElse(0);
  }

  @Override
  public void close() throws IOException {
    starter.interrupt();
    SSLServerSocket server = socket.get();
    if (server != null) {
      server.close();
    }
  }
}
