package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyException;
import dev.marcinromanowski.warden.api.SandboxHostNotReadyReason;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

final class HostToolCheck {

  static final int MOST_LINK_HOPS = 40;
  static final Map<Long, String> REFUSED_STATFS_MAGICS = Map.ofEntries(Map.entry(0x6573_5546L, "fuse"), Map.entry(0x6969L, "nfs"),
      Map.entry(0xFF53_4D42L, "cifs"), Map.entry(0xFE53_4D42L, "smb2"), Map.entry(0x517BL, "smb"), Map.entry(0x0102_1997L, "9p"),
      Map.entry(0x00C3_6400L, "ceph"), Map.entry(0x5346_414FL, "afs"), Map.entry(0x6B41_4653L, "afs"), Map.entry(0x7375_7245L, "coda"),
      Map.entry(0x0BD0_0BD0L, "lustre"), Map.entry(0x4750_4653L, "gpfs"), Map.entry(0x2003_0528L, "orangefs"),
      Map.entry(0x1983_0326L, "beegfs"));

  private static final int GROUP_AND_WORLD_WRITE = 0b000_010_010;
  private static final int ANY_EXECUTE = 0b001_001_001;
  private static final int SET_USER_ID = 0b100_000_000_000;
  private static final int STICKY = 0b001_000_000_000;
  private static final int SHEBANG_BYTES = 128;
  private static final String ANOTHER_PLACE = "Name a place whose directories only their owner can write";
  private static final String CLOSED_TO_OTHERS = "Take that write away with chmod go-w on it, or name a place whose directories only"
      + " their owner can write. A umask of 0002, which Ubuntu gives a user with a group of his own, makes such directories and files";

  private final HostToolFacts facts;
  private final boolean localOnly;

  HostToolCheck(HostToolFacts facts) {
    this(facts, true);
  }

  private HostToolCheck(HostToolFacts facts, boolean localOnly) {
    this.facts = Preconditions.nonNull(facts, "facts");
    this.localOnly = localOnly;
  }

  HostToolCheck onAnyFileSystem() {
    return new HostToolCheck(facts, false);
  }

  WalkedHostTool walk(String tool, Path given, int launchingUid, HostToolContent content) {
    Deque<String> pending = new ArrayDeque<>(segments(given));
    Path directory = Path.of("/");
    List<Path> hops = new ArrayList<>();
    List<Path> ownedByTheUser = new ArrayList<>();
    hop(tool, given, directory, launchingUid, hops, ownedByTheUser, !pending.isEmpty());
    int links = 0;
    while (!pending.isEmpty()) {
      String segment = pending.removeFirst();
      if (segment.equals(".")) {
        continue;
      }
      if (segment.equals("..")) {
        directory = directory.getParent() == null ? directory : directory.getParent();
        continue;
      }
      Path next = directory.resolve(segment);
      HostToolEntry entry = hop(tool, given, next, launchingUid, hops, ownedByTheUser, !pending.isEmpty());
      if (entry.kind() == HostToolKind.LINK) {
        links++;
        requireFewLinks(tool, given, links);
        Path target = entry.linkTarget()
            .orElseThrow();
        pending = followed(target, pending);
        directory = target.isAbsolute() ? Path.of("/") : directory;
        continue;
      }
      if (!pending.isEmpty() && entry.kind() != HostToolKind.DIRECTORY) {
        throw refused(tool, given, next, "reaches " + next + ", which is not a directory, before its last name");
      }
      directory = next;
    }
    requireContent(tool, given, directory, content);
    return new WalkedHostTool(tool, given, directory, List.copyOf(hops), List.copyOf(ownedByTheUser));
  }

  Path interpreterOf(String tool, Path script) {
    byte[] head;
    try {
      head = facts.head(script, SHEBANG_BYTES);
    } catch (IOException unreadable) {
      throw unreadable(tool, script, script, "cannot be read to find its interpreter: " + unreadable, unreadable);
    }
    String text = new String(head, StandardCharsets.ISO_8859_1);
    int end = text.indexOf('\n');
    if (!text.startsWith("#!") || end < 0) {
      throw refused(tool, script, script, "does not start with a #! line naming its interpreter");
    }
    String interpreter = text.substring(2, end)
        .strip()
        .split("[ \t]", 2)[0];
    Path path = Path.of(interpreter);
    if (!path.isAbsolute()) {
      throw refused(tool, script, script, "names the interpreter \"" + interpreter + "\", which is not an absolute path");
    }
    return path;
  }

  private HostToolEntry hop(String tool, Path given, Path path, int launchingUid, List<Path> hops, List<Path> ownedByTheUser,
      boolean entryFollows) {
    HostToolEntry entry = entryOf(tool, given, path);
    hops.add(path);
    requireLocalAndReplaceableOnlyByItsOwner(tool, given, path, entry, entryFollows);
    if (entry.owner() == 0) {
      return entry;
    }
    if (entry.owner() == launchingUid) {
      ownedByTheUser.add(path);
      return entry;
    }
    throw refused(tool, given, path, "passes through " + path + ", which uid " + entry.owner() + " owns, so that user could replace what"
        + " warden runs");
  }

  private void requireLocalFileSystem(String tool, Path given, Path path) {
    long magic;
    try {
      magic = facts.fileSystem(path)
          .magic();
    } catch (IOException unreadable) {
      throw unreadable(tool, given, path, "passes through " + path + ", whose file system cannot be read: " + unreadable, unreadable);
    }
    String refusedType = REFUSED_STATFS_MAGICS.get(magic);
    if (refusedType != null) {
      throw refused(tool, given, path, "passes through " + path + " on a " + refusedType + " (statfs magic 0x" + Long.toHexString(magic)
          + ") file system, which can report any owner and serve other bytes than it reports");
    }
  }

  private void requireLocalAndReplaceableOnlyByItsOwner(String tool, Path given, Path path, HostToolEntry entry, boolean entryFollows) {
    if (entry.kind() == HostToolKind.LINK) {
      return;
    }
    if (localOnly) {
      requireLocalFileSystem(tool, given, path);
    }
    if (entryFollows && stickyRootDirectory(entry)) {
      return;
    }
    if ((entry.mode() & GROUP_AND_WORLD_WRITE) != 0) {
      throw refused(tool, given, path, "passes through " + path + ", which a group or every user can write, so another user could"
          + " replace what warden runs. " + wayOut(entry));
    }
  }

  private static String wayOut(HostToolEntry entry) {
    return (entry.mode() & STICKY) == 0 ? CLOSED_TO_OTHERS : ANOTHER_PLACE;
  }

  private static boolean stickyRootDirectory(HostToolEntry entry) {
    return entry.kind() == HostToolKind.DIRECTORY && entry.owner() == 0 && (entry.mode() & STICKY) != 0;
  }

  private static void requireFewLinks(String tool, Path given, int links) {
    if (links > MOST_LINK_HOPS) {
      throw refused(tool, given, given, "passes through more than " + MOST_LINK_HOPS + " symbolic links");
    }
  }

  private static Deque<String> followed(Path target, Deque<String> pending) {
    List<String> resolved = new ArrayList<>(segments(target));
    resolved.addAll(pending);
    return new ArrayDeque<>(resolved);
  }

  private void requireContent(String tool, Path given, Path target, HostToolContent content) {
    HostToolEntry entry = entryOf(tool, given, target);
    if (content == HostToolContent.DIRECTORY && entry.kind() != HostToolKind.DIRECTORY) {
      throw refused(tool, given, target, notOf(target, content));
    }
    if (content == HostToolContent.DIRECTORY) {
      return;
    }
    if (entry.kind() != HostToolKind.FILE) {
      throw changed(tool, given, target, "resolves to " + target + ", which is not a regular file");
    }
    if ((entry.mode() & ANY_EXECUTE) == 0) {
      throw changed(tool, given, target, "resolves to " + target + ", which is not executable");
    }
    boolean setuidRoot = entry.owner() == 0 && (entry.mode() & SET_USER_ID) != 0;
    if (content == HostToolContent.SETUID_ROOT_FILE && !setuidRoot) {
      throw changed(tool, given, target, notOf(target, content));
    }
    if (content == HostToolContent.SETUID_ROOT_FILE) {
      return;
    }
    byte[] magic;
    try {
      magic = facts.head(target, HostToolContent.MAGIC_BYTES);
    } catch (IOException unreadable) {
      throw unreadable(tool, given, target, "resolves to " + target + ", which cannot be read: " + unreadable, unreadable);
    }
    if (!content.startsLikeOneOfItsMagics(magic)) {
      throw changed(tool, given, target, notOf(target, content));
    }
  }

  private static String notOf(Path target, HostToolContent content) {
    return "resolves to " + target + ", which is not " + content.description();
  }

  private HostToolEntry entryOf(String tool, Path given, Path path) {
    Optional<HostToolEntry> entry;
    try {
      entry = facts.entry(path);
    } catch (IOException | RuntimeException unreadable) {
      throw unreadable(tool, given, path, "passes through " + path + ", whose owner and mode cannot be read: " + unreadable, unreadable);
    }
    return entry.orElseThrow(() -> notReady(SandboxHostNotReadyReason.HOST_TOOL_MISSING, tool, given, path, "passes through "
        + path + ", which does not exist"));
  }

  private static List<String> segments(Path path) {
    List<String> names = new ArrayList<>();
    for (Path name : path) {
      names.add(name.toString());
    }
    return names;
  }

  static SandboxHostNotReadyException refused(String tool, Path given, Path atFault, String why) {
    return notReady(SandboxHostNotReadyReason.HOST_TOOL_REFUSED, tool, given, atFault, why);
  }

  private static SandboxHostNotReadyException changed(String tool, Path given, Path atFault, String why) {
    return notReady(SandboxHostNotReadyReason.HOST_TOOL_CHANGED, tool, given, atFault, why);
  }

  private static SandboxHostNotReadyException notReady(SandboxHostNotReadyReason reason, String tool, Path given, Path atFault,
      String why) {
    return new SandboxHostNotReadyException(refusal(tool, given, why), null, reason, atFault, OptionalInt.empty(), OptionalInt.empty());
  }

  static SandboxEstablishmentException unreadable(String tool, Path given, Path atFault, String why, Exception failure) {
    return lasts(failure) ? refused(tool, given, atFault, why)
        : new SandboxEstablishmentException(refusal(tool, given, why), failure);
  }

  static boolean lasts(Exception failedRead) {
    return failedRead instanceof NoSuchFileException || failedRead instanceof AccessDeniedException;
  }

  static String refusal(String tool, Path given, String why) {
    return "The host tool " + tool + " at " + given + " is refused: it " + why + ". Nothing was started";
  }
}
