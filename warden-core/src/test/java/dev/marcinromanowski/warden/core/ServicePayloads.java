package dev.marcinromanowski.warden.core;

import static dev.marcinromanowski.warden.core.ServiceRoutes.DECOY;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.core.ServiceRoutes.Listener;
import dev.marcinromanowski.warden.core.ServiceRoutes.Outcome;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

final class ServicePayloads {

  static final String COMMAND_LINE_TOOLS = "/Library/Developer/CommandLineTools";
  static final String HOMEBREW = "/opt/homebrew";

  private ServicePayloads() {}

  record Payload(
      String name,
      List<FilesystemRule> grants,
      Map<String, String> environment,
      Function<Listener, String> script,
      List<String> expected) {

    Outcome runIn(Path workspace, Listener listener) throws IOException {
      List<FilesystemRule> rules = new ArrayList<>(ServiceRoutes.workspaceRules(workspace));
      rules.addAll(grants);
      rules.addAll(traversalOf(workspace));
      grants.stream()
          .filter(rule -> rule.target().namesOneExactPath())
          .forEach(rule -> rules.addAll(traversalOf(rule.target().onlyPathNamed())));
      return ServiceRoutes.launch(
          workspace,
          rules,
          List.of(NetworkRule.allowHost(listener.host(), listener.port(), "payload: the listener")),
          environment,
          List.of("/bin/sh", "-c", script.apply(listener) + "; echo end=$?"));
    }
  }

  static Payload curl() {
    return new Payload(
        "curl",
        List.of(),
        Map.of(),
        listener ->
            "/usr/bin/curl -sS -m 5 -o /dev/null -w 'status=%{http_code}' -x \"$HTTP_PROXY\" "
                + listener.url("payload-curl-" + DECOY)
                + "; echo; /usr/bin/curl -sS -m 5 https://"
                + listener.host()
                + ":"
                + listener.port()
                + "/tls; echo tls=$?",
        List.of("status=502", "CONNECT tunnel failed, response 500", "tls=56"));
  }

  static Payload git() {
    String git = COMMAND_LINE_TOOLS + "/usr/bin/git";
    return new Payload(
        "git",
        installGrants(COMMAND_LINE_TOOLS),
        Map.of("HOME", "."),
        listener ->
            git
                + " init -q repo-$$ && cd repo-$$ && echo "
                + DECOY
                + " > file.txt && "
                + git
                + " add file.txt"
                + " && "
                + git
                + " -c user.name=probe -c user.email=probe@example.invalid commit -q -m probe && "
                + git
                + " log --format=commits=%s; "
                + git
                + " -c http.proxy=\"$HTTP_PROXY\" ls-remote "
                + listener.url("repo.git")
                + "; echo lsremote=$?",
        List.of("commits=probe", "The requested URL returned error: 502", "lsremote=128"));
  }

  static Payload perl() {
    return new Payload(
        "perl",
        List.of(),
        Map.of(),
        listener ->
            "/usr/bin/perl -MHTTP::Tiny -MDigest::SHA=sha256_hex -e 'print HTTP::Tiny->new(proxy =>"
                + " $ENV{HTTP_PROXY})->get(\""
                + listener.url("perl")
                + "\")->{status}, \" \", sha256_hex(\"x\"), \"\\n\"'",
        List.of("502 2d711642"));
  }

  static Payload python() {
    return new Payload(
        "python3",
        installGrants(HOMEBREW),
        Map.of(),
        listener ->
            HOMEBREW
                + "/bin/python3 -c 'import urllib.request, urllib.error, ssl, sqlite3, subprocess,"
                + " os; ssl.create_default_context();"
                + " sqlite3.connect(\":memory:\").execute(\"select 1\")\n"
                + "try:\n"
                + " urllib.request.urlopen(\""
                + listener.url("python")
                + "\", timeout=5); status = 200\n"
                + "except urllib.error.HTTPError as refused:\n"
                + " status = refused.code\n"
                + "print(status, subprocess.run([\"/bin/echo\", \"sub\"],"
                + " capture_output=True).stdout.decode().strip(), os.cpu_count() > 0)'",
        List.of("502 sub True"));
  }

  static Payload node() {
    return new Payload(
        "node",
        installGrants(HOMEBREW),
        Map.of(),
        listener ->
            HOMEBREW
                + "/opt/node@24/bin/node -e 'const proxy = new URL(process.env.HTTP_PROXY);"
                + " require(\"http\").get({host: proxy.hostname, port: proxy.port, path: \""
                + listener.url("node")
                + "\","
                + " headers: {Host: \""
                + listener.host()
                + ":"
                + listener.port()
                + "\"}}, response => { response.resume(); response.on(\"end\", () =>"
                + " console.log(response.statusCode,"
                + " require(\"child_process\").execFileSync(\"/bin/echo\","
                + " [\"sub\"]).toString().trim(), require(\"crypto\").randomBytes(4).length,"
                + " require(\"os\").cpus().length > 0)); });'",
        List.of("502 sub 4 true"));
  }

  static List<Payload> all() {
    return List.of(curl(), git(), perl(), python(), node());
  }

  static List<FilesystemRule> installGrants(String tree) {
    List<FilesystemRule> rules = new ArrayList<>();
    rules.add(
        FilesystemRule.allow(
            RulePath.tree(tree), "payload: install", AccessKind.READ, AccessKind.EXECUTE));
    rules.add(
        FilesystemRule.allow(RulePath.literal(tree), "payload: install root", AccessKind.READ));
    return rules;
  }

  private static List<FilesystemRule> traversalOf(Path directory) {
    List<FilesystemRule> rules = new ArrayList<>();
    for (Path ancestor = directory.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      rules.add(
          FilesystemRule.allow(
              RulePath.literal(ancestor), "payload: ancestor traversal", AccessKind.READ));
    }
    return rules;
  }
}
