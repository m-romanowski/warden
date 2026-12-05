package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class HeldLocksTest {

  private static final long SAME_INODE = 4242;
  private static final long DEVICE_259_1 = 259L << 8 | 1;
  private static final long DEVICE_0_42 = 42;

  @Test
  void flockIsListedOnlyOnItsOwnDeviceAndInode() {
    List<String> onAnotherDevice = List.of("1: FLOCK  ADVISORY  WRITE 812 00:2a:4242 0 EOF");
    List<String> onItsDevice = List.of("1: FLOCK  ADVISORY  WRITE 812 103:01:4242 0 EOF");

    assertThat(HeldLocks.listed(onAnotherDevice, DEVICE_259_1, SAME_INODE))
        .isFalse();
    assertThat(HeldLocks.listed(onItsDevice, DEVICE_259_1, SAME_INODE))
        .isTrue();
    assertThat(HeldLocks.listed(onAnotherDevice, DEVICE_0_42, SAME_INODE))
        .isTrue();
  }

  @Test
  void readLockOrPosixLockOnTheSameFileIsNotTheHeldFlock() {
    List<String> others = List.of("1: POSIX  ADVISORY  WRITE 812 103:01:4242 0 EOF", "2: FLOCK  ADVISORY  READ 812 103:01:4242 0 EOF");

    assertThat(HeldLocks.listed(others, DEVICE_259_1, SAME_INODE))
        .isFalse();
  }
}
