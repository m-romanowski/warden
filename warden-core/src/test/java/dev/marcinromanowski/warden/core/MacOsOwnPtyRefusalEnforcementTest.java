package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsOwnPtyRefusalEnforcementTest extends MacOsOwnPtyRefusalTest {
}
