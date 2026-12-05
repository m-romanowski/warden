package dev.marcinromanowski.warden.buildlogic

import org.gradle.api.tasks.testing.Test

abstract class EnforcementGate : Test()

abstract class SessionSweepGate : EnforcementGate()

abstract class KernelGate : EnforcementGate()
