package dev.marcinromanowski.warden.core;

import java.nio.file.Path;

record StartDirectoryScene(
    Path root,
    Path granted,
    String workingDirectory,
    String home,
    String pwd,
    String exception,
    String readWriteMount,
    String readOnlyMount,
    String relativeFile
) {

  static StartDirectoryScene of(Path root, String workingDirectory, Object home, String relativeFile) {
    return new StartDirectoryScene(root, root, workingDirectory, home.toString(), StartDirectoryProbe.NONE, StartDirectoryProbe.NONE,
        StartDirectoryProbe.NONE, StartDirectoryProbe.NONE, relativeFile);
  }

  StartDirectoryScene excepting(Path file) {
    return new StartDirectoryScene(root, granted, workingDirectory, home, pwd, file.toString(), readWriteMount, readOnlyMount,
        relativeFile);
  }

  StartDirectoryScene withPwd(Path spelled) {
    return new StartDirectoryScene(root, granted, workingDirectory, home, spelled.toString(), exception, readWriteMount, readOnlyMount,
        relativeFile);
  }

  StartDirectoryScene mounting(Path mount, boolean readOnly) {
    return new StartDirectoryScene(root, mount, workingDirectory, home, pwd, exception,
        readOnly ? StartDirectoryProbe.NONE : mount.toString(), readOnly ? mount.toString() : StartDirectoryProbe.NONE, relativeFile);
  }
}
