package dev.marcinromanowski.warden.core;

import org.eclipse.jetty.http.HttpCompliance;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.util.thread.ScheduledExecutorScheduler;
import org.eclipse.jetty.util.thread.Scheduler;

final class WrappedEndPoints {

  static final Scheduler STARTED = started();

  private WrappedEndPoints() {
  }

  static Utf8HostEndPoint over(EndPoint endPoint) {
    return new Utf8HostEndPoint(endPoint, Runnable::run, STARTED, new Utf8HostRequestStream(8192, HttpCompliance.RFC9110));
  }

  private static Scheduler started() {
    ScheduledExecutorScheduler scheduler = new ScheduledExecutorScheduler("test-scheduler", true);
    try {
      scheduler.start();
    } catch (Exception failure) {
      throw new IllegalStateException("the test scheduler did not start", failure);
    }
    return scheduler;
  }
}
