package dev.marcinromanowski.warden.api;

import java.time.Duration;
import java.util.Optional;

/**
 * How long the sandbox waits at each point where it can wait forever. A caller whose payload or
 * machine differs overrides the one that does not fit rather than the whole set.
 *
 * @param privilegedCommand how long a root helper invocation may take before it is killed and the
 *     launch fails, and on macOS how long the {@code getconf} call that names
 *     {@code DARWIN_USER_TEMP_DIR} may take. A JVM keeps {@code getconf}'s answer, and asks again at
 *     its next launch after a call that failed. A root helper's wait counts only the time warden spends waiting on it:
 *     each check adds the time since the last one, but at most an eighth of this timeout and at most 250 ms, so a stop
 *     of the JVM costs at most that much of it. It is at least {@link #MINIMUM_PRIVILEGED_COMMAND}
 * @param privilegedOutputDrain how long to keep collecting a killed helper's output after it has
 *     exited, so a failure still carries what the helper said, and then how long to wait for the rest of
 *     its input to be taken
 * @param gracefulShutdown how long a sandboxed process is given to exit on its own before it is
 *     killed
 * @param controlPlaneRelayDrain how long the control-plane relay waits for its other pump to
 *     finish once a response is complete, and for its accept loop to leave its listener when it
 *     closes, and how long an exchange still running then may take to finish before it is cut,
 *     which the close does not wait for
 * @param bindGuardPollInterval on macOS, how long the control-plane bind guard waits between the
 *     end of one query and the start of the next
 * @param bindGuardQueryTimeout on macOS, how long one bind guard query may take, its output
 *     included, before it counts as no answer
 * @param bindGuardBlindLimit on macOS, how long the bind guard may go without an answer before its
 *     next failed query destroys the process tree
 * @param bindGuardLastUserWait on macOS, how long the destroy waits for the query that names the
 *     socket's last user in its report
 * @param bindGuardStillListeningWait on macOS, how long after the destroy the bind guard asks what
 *     still listens
 * @param bindGuardCloseWait on macOS, the caller's setting for how long closing the bind guard
 *     waits, from the close's start, for the reports of a destroy it made. It gives up on a report the
 *     guard has not made by {@link #BIND_GUARD_END_ALLOWANCE} before that and says so in one line.
 *     A report the guard has made is never dropped here, whether the consumer took it yet or not. Empty
 *     means derived from the destroy's own deadlines, see {@link #effectiveBindGuardCloseWait()}
 * @param payloadStart on Linux, how long a launch waits from the capture's start, right after bwrap starts, for
 *     bwrap's pid-namespace init to appear, and then how long that init may go without its CPU time changing before it
 *     has started bwrap's command process and waits on it, the point at which the init ends with bwrap. A launch that
 *     passes it is refused, its sandbox killed, and warden lets no payload go. A launch returns only once that point is
 *     reached. It lies between {@link #MINIMUM_PAYLOAD_START} and {@link #MAXIMUM_PAYLOAD_START}
 * @param setupCeiling on Linux, the longest a launch waits from the capture's start for that point however busy the
 *     init is, so a setup that keeps burning CPU still ends. It lies between {@code payloadStart} and
 *     {@link #MAXIMUM_SETUP_CEILING}. Both bounds count only the time the launch spends sampling: each sample adds the time
 *     since the last one, but at most an eighth of {@code payloadStart} and at most 250 ms, so a JVM stopped or starved
 *     for any length loses no launch to that time, and a refusal comes later instead
 * @param macOsProfileCheck on macOS, how long the profile check may take to apply the profile before the payload
 *     launches
 * @param diagnosticsStall on macOS, how long one call of the diagnostics consumer may run before another thread that
 *     waits to deliver a line takes over delivery, so a stalled consumer call holds back no other call's lines. It counts only time
 *     spent inside consumer calls and lies between {@link #MINIMUM_DIAGNOSTICS_STALL} and
 *     {@link #MAXIMUM_DIAGNOSTICS_STALL}
 * @param portKeeperRelease on macOS, how long the release of a session's port keeper, and the cleanup of a refused port
 *     keeper start, each wait for the keeper and its intermediate process to end once they are signalled, between
 *     {@link #MINIMUM_PORT_KEEPER_RELEASE} and {@link #MAXIMUM_PORT_KEEPER_RELEASE}
 * @param portKeeperReleasePoll on macOS, how long each port keeper wait pauses between two reads: the wait for the
 *     intermediate process at a start, and the release and cleanup waits, between
 *     {@link #MINIMUM_PORT_KEEPER_RELEASE_POLL} and {@link #MAXIMUM_PORT_KEEPER_RELEASE_POLL}
 * @param portKeeperStart on macOS, how long a launch waits for the session's port keeper to start and be verified
 *     before it refuses, between {@link #MINIMUM_PORT_KEEPER_START} and {@link #MAXIMUM_PORT_KEEPER_START}
 * @param shutdownWait on macOS, warden's shutdown hook returns within the largest {@code shutdownWait} among the
 *     sessions open when it starts closing them. What is still running then ends with the JVM, and the next launch on
 *     the same session root reclaims it. It lies between {@link #MINIMUM_SHUTDOWN_WAIT} and
 *     {@link #MAXIMUM_SHUTDOWN_WAIT}
 * @param sessionRootWait on macOS, how long a launch waits for the lock of its session root, which every launch on the
 *     same root holds while it reclaims the sessions earlier JVMs left there and creates its own session's record. A
 *     launch that does not get the lock in that time is refused, naming the root, and never goes on without it. It lies
 *     between {@link #MINIMUM_SESSION_ROOT_WAIT} and {@link #MAXIMUM_SESSION_ROOT_WAIT}
 * @param abandonedSessionReclaim on macOS, how long a launch that took the session root lock without waiting may spend
 *     in all confirming the end of the sessions earlier JVMs left on that root and releasing their ports. The session it
 *     reaches last may take up to {@link #MINIMUM_ABANDONED_SESSION_RECLAIM} plus {@link #MINIMUM_PORT_KEEPER_RELEASE}
 *     more. A session whose end is not confirmed in that time, or that the
 *     launch reaches after it, is left for a later launch, its proxy port is not handed to this launch, and a launch with
 *     a control-plane hint on one of its ports is refused. It lies between {@link #MINIMUM_ABANDONED_SESSION_RECLAIM} and
 *     {@link #MAXIMUM_ABANDONED_SESSION_RECLAIM}
 * @param controlPlanePairingWait on Linux, how long a control-plane caller waits for one of the
 *     {@link SandboxLimits#controlPlaneConnections()} connections, each of which stays taken until the payload ends
 *     its side and its caller has read the answer. A caller still waiting then is closed
 *     without a byte. It lies between {@link #MINIMUM_CONTROL_PLANE_PAIRING_WAIT} and {@link #MAXIMUM_CONTROL_PLANE_PAIRING_WAIT}
 */
public record SandboxTimeouts(
    Duration privilegedCommand,
    Duration privilegedOutputDrain,
    Duration gracefulShutdown,
    Duration controlPlaneRelayDrain,
    Duration bindGuardPollInterval,
    Duration bindGuardQueryTimeout,
    Duration bindGuardBlindLimit,
    Duration bindGuardLastUserWait,
    Duration bindGuardStillListeningWait,
    Optional<Duration> bindGuardCloseWait,
    Duration payloadStart,
    Duration setupCeiling,
    Duration macOsProfileCheck,
    Duration diagnosticsStall,
    Duration portKeeperRelease,
    Duration portKeeperReleasePoll,
    Duration portKeeperStart,
    Duration shutdownWait,
    Duration sessionRootWait,
    Duration abandonedSessionReclaim,
    Duration controlPlanePairingWait
) {

  /**
   * The privileged-command timeout used unless overridden.
   */
  public static final Duration DEFAULT_PRIVILEGED_COMMAND = Duration.ofMinutes(3);
  /** The shortest privileged-command timeout. */
  public static final Duration MINIMUM_PRIVILEGED_COMMAND = Duration.ofSeconds(1);
  /** The privileged-output drain timeout used unless overridden. */
  public static final Duration DEFAULT_PRIVILEGED_OUTPUT_DRAIN = Duration.ofSeconds(5);
  /** The graceful-shutdown timeout used unless overridden. */
  public static final Duration DEFAULT_GRACEFUL_SHUTDOWN = Duration.ofSeconds(5);
  /** The control-plane relay drain timeout used unless overridden. */
  public static final Duration DEFAULT_CONTROL_PLANE_RELAY_DRAIN = Duration.ofSeconds(5);
  /** The bind guard poll interval used unless overridden. */
  public static final Duration DEFAULT_BIND_GUARD_POLL_INTERVAL = Duration.ofMillis(500);
  /** The bind guard query timeout used unless overridden. */
  public static final Duration DEFAULT_BIND_GUARD_QUERY_TIMEOUT = Duration.ofSeconds(3);
  /** The bind guard blind limit used unless overridden. */
  public static final Duration DEFAULT_BIND_GUARD_BLIND_LIMIT = Duration.ofSeconds(15);
  /** The bind guard last-user wait used unless overridden. */
  public static final Duration DEFAULT_BIND_GUARD_LAST_USER_WAIT = Duration.ofMillis(250);
  /** The bind guard still-listening wait used unless overridden. */
  public static final Duration DEFAULT_BIND_GUARD_STILL_LISTENING_WAIT = Duration.ofMillis(300);
  /** The payload start bound used unless overridden. */
  public static final Duration DEFAULT_PAYLOAD_START = Duration.ofSeconds(63);
  /** The shortest payload start bound. */
  public static final Duration MINIMUM_PAYLOAD_START = Duration.ofSeconds(1);
  /** The longest payload start bound. */
  public static final Duration MAXIMUM_PAYLOAD_START = Duration.ofMinutes(10);
  /** The setup ceiling used unless overridden. */
  public static final Duration DEFAULT_SETUP_CEILING = Duration.ofSeconds(1554);
  /** The longest setup ceiling. The shortest is the payload start bound. */
  public static final Duration MAXIMUM_SETUP_CEILING = Duration.ofHours(24);
  /** The macOS profile check timeout used unless overridden. */
  public static final Duration DEFAULT_MAC_OS_PROFILE_CHECK = Duration.ofSeconds(10);
  /** The default diagnostics stall bound, ten seconds. */
  public static final Duration DEFAULT_DIAGNOSTICS_STALL = Duration.ofSeconds(10);
  /** The shortest diagnostics stall bound a caller may set. */
  public static final Duration MINIMUM_DIAGNOSTICS_STALL = Duration.ofSeconds(1);
  /** The longest diagnostics stall bound a caller may set. */
  public static final Duration MAXIMUM_DIAGNOSTICS_STALL = Duration.ofMinutes(10);
  /** The port keeper release wait used unless overridden, two seconds. */
  public static final Duration DEFAULT_PORT_KEEPER_RELEASE = Duration.ofSeconds(2);
  /** The shortest port keeper release wait a caller may set. */
  public static final Duration MINIMUM_PORT_KEEPER_RELEASE = Duration.ofMillis(50);
  /** The longest port keeper release wait a caller may set. */
  public static final Duration MAXIMUM_PORT_KEEPER_RELEASE = Duration.ofMinutes(10);
  /** The port keeper release poll used unless overridden, fifty milliseconds. */
  public static final Duration DEFAULT_PORT_KEEPER_RELEASE_POLL = Duration.ofMillis(50);
  /** The shortest port keeper release poll a caller may set. */
  public static final Duration MINIMUM_PORT_KEEPER_RELEASE_POLL = Duration.ofMillis(5);
  /** The longest port keeper release poll a caller may set. */
  public static final Duration MAXIMUM_PORT_KEEPER_RELEASE_POLL = Duration.ofMillis(500);
  /** The port keeper start bound used unless overridden, ten seconds. */
  public static final Duration DEFAULT_PORT_KEEPER_START = Duration.ofSeconds(10);
  /** The shortest port keeper start bound a caller may set. */
  public static final Duration MINIMUM_PORT_KEEPER_START = Duration.ofSeconds(1);
  /** The longest port keeper start bound a caller may set. */
  public static final Duration MAXIMUM_PORT_KEEPER_START = Duration.ofMinutes(10);
  /** The shutdown wait used unless overridden. */
  public static final Duration DEFAULT_SHUTDOWN_WAIT = Duration.ofSeconds(10);
  /** The shortest shutdown wait a caller may set. */
  public static final Duration MINIMUM_SHUTDOWN_WAIT = Duration.ofSeconds(1);
  /** The longest shutdown wait a caller may set. */
  public static final Duration MAXIMUM_SHUTDOWN_WAIT = Duration.ofMinutes(2);
  /** The session root wait used unless overridden, sixty seconds. */
  public static final Duration DEFAULT_SESSION_ROOT_WAIT = Duration.ofSeconds(60);
  /** The shortest session root wait a caller may set. */
  public static final Duration MINIMUM_SESSION_ROOT_WAIT = Duration.ofSeconds(1);
  /** The longest session root wait a caller may set. */
  public static final Duration MAXIMUM_SESSION_ROOT_WAIT = Duration.ofMinutes(10);
  /** The abandoned session reclaim bound used unless overridden, five seconds. */
  public static final Duration DEFAULT_ABANDONED_SESSION_RECLAIM = Duration.ofSeconds(5);
  /** The shortest abandoned session reclaim bound a caller may set. */
  public static final Duration MINIMUM_ABANDONED_SESSION_RECLAIM = Duration.ofSeconds(3);
  /** The longest abandoned session reclaim bound a caller may set. */
  public static final Duration MAXIMUM_ABANDONED_SESSION_RECLAIM = Duration.ofSeconds(30);
  /** The control-plane pairing wait used unless overridden, ten seconds. */
  public static final Duration DEFAULT_CONTROL_PLANE_PAIRING_WAIT = Duration.ofSeconds(10);
  /** The shortest control-plane pairing wait a caller may set. */
  public static final Duration MINIMUM_CONTROL_PLANE_PAIRING_WAIT = Duration.ofSeconds(1);
  /** The longest control-plane pairing wait a caller may set. */
  public static final Duration MAXIMUM_CONTROL_PLANE_PAIRING_WAIT = Duration.ofMinutes(10);
  /** How long closing the bind guard waits for its own threads to end once its last report is made. It waits for no consumer. */
  public static final Duration BIND_GUARD_END_ALLOWANCE = Duration.ofMillis(200);
  /**
   * The longest any timeout may be. The derived bind guard close wait adds two timeouts, and a timeout is held in
   * nanoseconds, as a deadline that is a reading of {@link System#nanoTime()} plus the timeout or as a bound that counted
   * time is compared with, so a longer one would overflow a {@code long} where it is used rather than where it is set.
   */
  public static final Duration MAXIMUM = Duration.ofDays(10_000);

  /**
   * Validates that every timeout is present, positive and at most {@link #MAXIMUM}, and that each
   * one with a range of its own lies inside it.
   */
  public SandboxTimeouts {
    privilegedCommand = atLeast(positive(privilegedCommand, "privilegedCommand"), "privilegedCommand", MINIMUM_PRIVILEGED_COMMAND);
    privilegedOutputDrain = positive(privilegedOutputDrain, "privilegedOutputDrain");
    gracefulShutdown = positive(gracefulShutdown, "gracefulShutdown");
    controlPlaneRelayDrain = positive(controlPlaneRelayDrain, "controlPlaneRelayDrain");
    bindGuardPollInterval = positive(bindGuardPollInterval, "bindGuardPollInterval");
    bindGuardQueryTimeout = positive(bindGuardQueryTimeout, "bindGuardQueryTimeout");
    bindGuardBlindLimit = positive(bindGuardBlindLimit, "bindGuardBlindLimit");
    bindGuardLastUserWait = positive(bindGuardLastUserWait, "bindGuardLastUserWait");
    bindGuardStillListeningWait = positive(bindGuardStillListeningWait, "bindGuardStillListeningWait");
    bindGuardCloseWait = Preconditions.nonNull(bindGuardCloseWait, "bindGuardCloseWait")
        .map(wait -> positive(wait, "bindGuardCloseWait"));
    payloadStart = within(payloadStart, "payloadStart", MINIMUM_PAYLOAD_START, MAXIMUM_PAYLOAD_START);
    setupCeiling = within(setupCeiling, "setupCeiling", payloadStart, MAXIMUM_SETUP_CEILING);
    macOsProfileCheck = positive(macOsProfileCheck, "macOsProfileCheck");
    diagnosticsStall = within(diagnosticsStall, "diagnosticsStall", MINIMUM_DIAGNOSTICS_STALL, MAXIMUM_DIAGNOSTICS_STALL);
    portKeeperRelease = within(portKeeperRelease, "portKeeperRelease", MINIMUM_PORT_KEEPER_RELEASE, MAXIMUM_PORT_KEEPER_RELEASE);
    portKeeperReleasePoll = within(portKeeperReleasePoll, "portKeeperReleasePoll", MINIMUM_PORT_KEEPER_RELEASE_POLL,
        MAXIMUM_PORT_KEEPER_RELEASE_POLL);
    portKeeperStart = within(portKeeperStart, "portKeeperStart", MINIMUM_PORT_KEEPER_START, MAXIMUM_PORT_KEEPER_START);
    shutdownWait = within(shutdownWait, "shutdownWait", MINIMUM_SHUTDOWN_WAIT, MAXIMUM_SHUTDOWN_WAIT);
    sessionRootWait = within(sessionRootWait, "sessionRootWait", MINIMUM_SESSION_ROOT_WAIT, MAXIMUM_SESSION_ROOT_WAIT);
    abandonedSessionReclaim = within(abandonedSessionReclaim, "abandonedSessionReclaim", MINIMUM_ABANDONED_SESSION_RECLAIM,
        MAXIMUM_ABANDONED_SESSION_RECLAIM);
    controlPlanePairingWait = within(controlPlanePairingWait, "controlPlanePairingWait", MINIMUM_CONTROL_PLANE_PAIRING_WAIT,
        MAXIMUM_CONTROL_PLANE_PAIRING_WAIT);
  }

  /**
   * The bind guard close wait in use: the one the caller set, counted from the close's start, after
   * which a close waits for no report the guard has not made. Or else the derived one, counted from the
   * instant the destroy ran: the still-listening wait and the query timeout, which end at the third
   * query's own deadline, then {@link #BIND_GUARD_END_ALLOWANCE}. A derived close waits for the
   * guard to make the destroy's last report, however late the machine wakes the thread that makes it,
   * and only then for at most that allowance for the guard's threads to end.
   */
  public Duration effectiveBindGuardCloseWait() {
    return bindGuardCloseWait.orElseGet(() -> bindGuardStillListeningWait.plus(bindGuardQueryTimeout)
        .plus(BIND_GUARD_END_ALLOWANCE));
  }

  /** The defaults every launch uses unless the caller overrides them. */
  public static SandboxTimeouts defaults() {
    return new SandboxTimeouts(
        DEFAULT_PRIVILEGED_COMMAND,
        DEFAULT_PRIVILEGED_OUTPUT_DRAIN,
        DEFAULT_GRACEFUL_SHUTDOWN,
        DEFAULT_CONTROL_PLANE_RELAY_DRAIN,
        DEFAULT_BIND_GUARD_POLL_INTERVAL,
        DEFAULT_BIND_GUARD_QUERY_TIMEOUT,
        DEFAULT_BIND_GUARD_BLIND_LIMIT,
        DEFAULT_BIND_GUARD_LAST_USER_WAIT,
        DEFAULT_BIND_GUARD_STILL_LISTENING_WAIT,
        Optional.empty(),
        DEFAULT_PAYLOAD_START,
        DEFAULT_SETUP_CEILING,
        DEFAULT_MAC_OS_PROFILE_CHECK,
        DEFAULT_DIAGNOSTICS_STALL,
        DEFAULT_PORT_KEEPER_RELEASE,
        DEFAULT_PORT_KEEPER_RELEASE_POLL,
        DEFAULT_PORT_KEEPER_START,
        DEFAULT_SHUTDOWN_WAIT,
        DEFAULT_SESSION_ROOT_WAIT,
        DEFAULT_ABANDONED_SESSION_RECLAIM,
        DEFAULT_CONTROL_PLANE_PAIRING_WAIT
    );
  }

  /** Returns a copy with the privileged-command timeout replaced. */
  public SandboxTimeouts withPrivilegedCommand(Duration timeout) {
    return new SandboxTimeouts(
        timeout,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the privileged-output drain timeout replaced. */
  public SandboxTimeouts withPrivilegedOutputDrain(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        timeout,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the graceful-shutdown timeout replaced. */
  public SandboxTimeouts withGracefulShutdown(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        timeout,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the control-plane relay drain timeout replaced. */
  public SandboxTimeouts withControlPlaneRelayDrain(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        timeout,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard poll interval replaced. */
  public SandboxTimeouts withBindGuardPollInterval(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        timeout,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard query timeout replaced. */
  public SandboxTimeouts withBindGuardQueryTimeout(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        timeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard blind limit replaced. */
  public SandboxTimeouts withBindGuardBlindLimit(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        timeout,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard last-user wait replaced. */
  public SandboxTimeouts withBindGuardLastUserWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        timeout,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard still-listening wait replaced. */
  public SandboxTimeouts withBindGuardStillListeningWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        timeout,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the bind guard close wait replaced. */
  public SandboxTimeouts withBindGuardCloseWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        Optional.of(Preconditions.nonNull(timeout, "bindGuardCloseWait")),
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the payload start bound replaced. */
  public SandboxTimeouts withPayloadStart(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        timeout,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the setup ceiling replaced. */
  public SandboxTimeouts withSetupCeiling(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        timeout,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the macOS profile check timeout replaced. */
  public SandboxTimeouts withMacOsProfileCheck(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        timeout,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the diagnostics stall bound replaced. */
  public SandboxTimeouts withDiagnosticsStall(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        timeout,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the port keeper release wait replaced. */
  public SandboxTimeouts withPortKeeperRelease(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        timeout,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the port keeper release poll replaced. */
  public SandboxTimeouts withPortKeeperReleasePoll(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        timeout,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the port keeper start bound replaced. */
  public SandboxTimeouts withPortKeeperStart(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        timeout,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the shutdown wait replaced. */
  public SandboxTimeouts withShutdownWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        timeout,
        sessionRootWait,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the session root wait replaced. */
  public SandboxTimeouts withSessionRootWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        timeout,
        abandonedSessionReclaim,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the abandoned session reclaim bound replaced. */
  public SandboxTimeouts withAbandonedSessionReclaim(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        timeout,
        controlPlanePairingWait
    );
  }

  /** Returns a copy with the control-plane pairing wait replaced. */
  public SandboxTimeouts withControlPlanePairingWait(Duration timeout) {
    return new SandboxTimeouts(
        privilegedCommand,
        privilegedOutputDrain,
        gracefulShutdown,
        controlPlaneRelayDrain,
        bindGuardPollInterval,
        bindGuardQueryTimeout,
        bindGuardBlindLimit,
        bindGuardLastUserWait,
        bindGuardStillListeningWait,
        bindGuardCloseWait,
        payloadStart,
        setupCeiling,
        macOsProfileCheck,
        diagnosticsStall,
        portKeeperRelease,
        portKeeperReleasePoll,
        portKeeperStart,
        shutdownWait,
        sessionRootWait,
        abandonedSessionReclaim,
        timeout
    );
  }

  private static Duration within(Duration timeout, String name, Duration shortest, Duration longest) {
    Duration required = Preconditions.nonNull(timeout, name);
    if (required.compareTo(shortest) < 0 || required.compareTo(longest) > 0) {
      throw new IllegalArgumentException(name + " must be between " + shortest + " and " + longest);
    }
    return required;
  }

  private static Duration atLeast(Duration timeout, String name, Duration shortest) {
    if (timeout.compareTo(shortest) < 0) {
      throw new IllegalArgumentException(name + " must be at least " + shortest);
    }
    return timeout;
  }

  private static Duration positive(Duration timeout, String name) {
    Duration required = Preconditions.nonNull(timeout, name);
    if (required.isZero() || required.isNegative()) {
      throw new IllegalArgumentException(name + " must be positive");
    }
    if (required.compareTo(MAXIMUM) > 0) {
      throw new IllegalArgumentException(name + " must be at most " + MAXIMUM);
    }
    return required;
  }
}
