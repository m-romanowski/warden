package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

final class Embedder {

  static final String REMOVED = "ROW_REMOVED";
  static final String CHANGED = "ROW_CHANGED";
  static final String ADDED = "ROW_ADDED";
  static final List<String> VARIABLES = List.of(REMOVED, CHANGED, ADDED);

  private static final Duration CHILD_LIMIT = Duration.ofSeconds(120);
  private static final String SOURCE =
      """
      #include <dlfcn.h>
      #include <jni.h>
      #include <pthread.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <sys/prctl.h>

      static int count;
      static char **arguments;

      static void change(void) {
        unsetenv("ROW_REMOVED");
        setenv("ROW_CHANGED", "new", 1);
        setenv("ROW_ADDED", "added", 1);
      }

      static void *run(void *ignored) {
        (void) ignored;
        void *library = dlopen(arguments[2], RTLD_NOW | RTLD_GLOBAL);
        if (!library) {
          exit(2);
        }
        jint (*create)(JavaVM **, void **, void *) = (jint (*)(JavaVM **, void **, void *)) dlsym(library, "JNI_CreateJavaVM");
        char *path = malloc(strlen(arguments[3]) + 64);
        sprintf(path, "-Djava.class.path=%s", arguments[3]);
        JavaVMOption options[2];
        memset(options, 0, sizeof options);
        options[0].optionString = path;
        options[1].optionString = "--enable-native-access=ALL-UNNAMED";
        JavaVMInitArgs with;
        memset(&with, 0, sizeof with);
        with.version = JNI_VERSION_10;
        with.nOptions = 2;
        with.options = options;
        JavaVM *vm;
        JNIEnv *env;
        if (create(&vm, (void **) &env, &with)) {
          exit(3);
        }
        if (!strcmp(arguments[1], "changed-late")) {
          change();
        }
        jclass type = (*env)->FindClass(env, arguments[4]);
        if (!type) {
          exit(4);
        }
        jmethodID entry = (*env)->GetStaticMethodID(env, type, "main", "([Ljava/lang/String;)V");
        jobjectArray given = (*env)->NewObjectArray(env, count - 5, (*env)->FindClass(env, "java/lang/String"), 0);
        for (int at = 5; at < count; at++) {
          (*env)->SetObjectArrayElement(env, given, at - 5, (*env)->NewStringUTF(env, arguments[at]));
        }
        (*env)->CallStaticVoidMethod(env, type, entry, given);
        if ((*env)->ExceptionCheck(env)) {
          (*env)->ExceptionDescribe(env);
          exit(5);
        }
        fflush(0);
        exit(0);
      }

      int main(int argc, char **argv) {
        count = argc;
        arguments = argv;
        if (!strcmp(argv[1], "changed-early")) {
          change();
        }
        if (!strcmp(argv[1], "not-dumpable")) {
          prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
        pthread_t thread;
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, 8 << 20);
        pthread_create(&thread, &attributes, run, 0);
        if (!strcmp(argv[1], "first-thread-ends")) {
          pthread_exit(0);
        }
        pthread_join(thread, 0);
        return 0;
      }
      """;

  private Embedder() {
  }

  static Map<String, String> probe(Path scratch, Path root, String mode, String scenario) throws IOException {
    Path home = Path.of(System.getProperty("java.home"));
    Path directory = Files.createDirectories(scratch.resolve("embedder-" + mode));
    Path program = ServiceRoutes.compile(directory, "embed", SOURCE, "-I" + home.resolve("include"), "-I" + home.resolve("include")
        .resolve("linux"));
    List<String> command = List.of(program.toString(), mode, home.resolve("lib")
        .resolve("server")
        .resolve("libjvm.so")
        .toString(), System.getProperty("java.class.path"), PayloadParityProbe.class.getName()
            .replace('.', '/'), scenario, root.toString());
    SandboxExecResult child = TestProcesses.completed(TestProcesses.start(command, root, Map.of(REMOVED, "old", CHANGED, "old")),
        CHILD_LIMIT, command);
    Map<String, String> reported = PayloadParityProbe.reported(child.output());
    System.out.println("OBSERVED " + mode + " child exit " + child.exitCode() + " " + reported);
    return reported;
  }
}
