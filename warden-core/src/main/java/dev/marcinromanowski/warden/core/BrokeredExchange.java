package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.BrokeredRequest;
import dev.marcinromanowski.warden.api.BrokeredResponse;
import dev.marcinromanowski.warden.api.BrokeredUpstream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpHeaderValue;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.BufferUtil;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.thread.Scheduler;

final class BrokeredExchange {

  private static final Runnable WOKEN = () -> {
  };
  private static final Flow.Subscription FINISHED = BrokeredDiscard.unrequested();
  private static final byte LINE_FEED = '\n';
  private static final BrokeredOutcome DONE = new BrokeredOutcome(BrokeredState.DONE, 0, "");

  private final Request request;
  private final Response response;
  private final Callback jettyCallback;
  private final ClientExchange line;
  private final String subject;
  private final BrokeredUpstream upstream;
  private final BrokeredRequest brokered;
  private final BrokeredUpload upload;
  private final BrokeredExchanges exchanges;
  private final BrokeredLiveCalls live;
  private final Scheduler scheduler;
  private final ReentrantLock jetty = new ReentrantLock();
  private final AtomicReference<BrokeredOutcome> outcome = new AtomicReference<>(BrokeredOutcome.WAITING);
  private final AtomicBoolean completed = new AtomicBoolean();
  private final AtomicReference<Flow.Subscription> given = new AtomicReference<>();
  private final LinkedBlockingQueue<Runnable> events = new LinkedBlockingQueue<>();
  private final Object interrupts = new Object();
  private Runnable ending;
  private Object openGap;
  private int parts = 2;
  private boolean finishing;
  private boolean uploadRetired;
  private boolean answered;
  private boolean abandoned;
  private volatile Thread exchangeThread;
  private volatile Thread uploadThread;
  private volatile Scheduler.Task answerTimer;
  private volatile Scheduler.Task gapTimer;
  private volatile Scheduler.Task silenceTimer;
  private CompletableFuture<BrokeredResponse> future;
  private boolean responseTaken;
  private Flow.Publisher<List<ByteBuffer>> heldBody;
  private Flow.Subscription subscription;
  private boolean owed;
  private Optional<ByteBuffer> silenceLine = Optional.empty();
  private Duration silence;
  private Optional<ByteBuffer> heldBatch = Optional.empty();
  private boolean betweenLines = true;
  private long silences;
  private boolean writing;
  private boolean bodyEnded;
  private boolean finished;

  BrokeredExchange(
      Request request,
      Response response,
      Callback callback,
      ClientExchange line,
      BrokeredTarget target,
      BrokeredExchanges exchanges,
      BrokeredLiveCalls live
  ) {
    this.request = request;
    this.response = response;
    this.jettyCallback = callback;
    this.line = line;
    this.subject = line.subject();
    this.upstream = target.upstream();
    this.exchanges = exchanges;
    this.live = live;
    this.scheduler = request.getComponents()
        .getScheduler();
    this.upload = new BrokeredUpload(this, request, upstream.requestBodyLimit());
    long length = request.getLength();
    OptionalLong declared = length >= 0 && !chunked() ? OptionalLong.of(length) : OptionalLong.empty();
    BrokeredPath path = target.path();
    this.brokered = BrokeredRequest.of(target.method(), path.path(), path.query(), target.fields(), declared, upload);
  }

  void start() {
    exchanges.opened(this);
    line.uploadsBrokered(this::requestEnded);
    request.addIdleTimeoutListener(idle -> false);
    request.addFailureListener(failure -> connectionFailed());
    if (exchanges.closing()) {
      decide(closedOrGone(), closedOrGone());
    }
    exchanges.start("exchange", this::exchange);
  }

  void close(Executor endsOn) {
    decide(closedOrGone(), closedOrGone(), endsOn);
    interruptTheOthers();
  }

  private void exchange() {
    exchangeThread = Thread.currentThread();
    try {
      answerTimer = timer(this::answerTimedOut, upstream.answerTimeout());
      if (!settled()) {
        call();
      }
      while (!finished) {
        Runnable event;
        try {
          event = events.take();
        } catch (InterruptedException woken) {
          event = WOKEN;
        }
        event.run();
        if (settled()) {
          finish();
        }
      }
    } catch (Throwable unexpected) {
      LaunchCleanup.releaseOnto(unexpected, this::hookFailed, this::finishOnce);
      throw unexpected;
    } finally {
      partEnded();
    }
  }

  private void finishOnce() {
    if (!finished) {
      finish();
    }
  }

  private void call() {
    CompletableFuture<BrokeredResponse> called = answerOf(() -> upstream.handler()
        .handle(brokered));
    if (called == null) {
      hookFailed();
      return;
    }
    future = called;
    inHook(() -> called.whenComplete((answer, failure) -> answerArrived()));
  }

  private void answerArrived() {
    boolean late;
    synchronized (this) {
      answered = true;
      late = abandoned;
    }
    if (late) {
      exchanges.startCounted("discard", live, () -> discard(future));
      return;
    }
    events.add(this::answer);
  }

  private void answer() {
    if (outcome.get() != BrokeredOutcome.WAITING) {
      return;
    }
    BrokeredResponse answer = answerOf(() -> future.get());
    if (answer == null) {
      hookFailed();
      return;
    }
    responseTaken = true;
    heldBody = answer.body();
    silenceLine = answer.lineInSilence()
        .map(line -> ByteBuffer.wrap(line.getBytes(StandardCharsets.UTF_8)));
    silence = answer.silenceBeforeTheLine()
        .orElse(null);
    boolean bodiless = HttpMethod.HEAD.is(request.getMethod()) || answer.status() == HttpStatus.NO_CONTENT_204
        || answer.status() == HttpStatus.NOT_MODIFIED_304;
    exchanges.beforeDecision(BrokeredState.HEAD);
    jetty.lock();
    try {
      if (!transition(BrokeredOutcome.WAITING, BrokeredOutcome.HEAD)) {
        return;
      }
      cancel(answerTimer);
      response.setStatus(answer.status());
      BrokeredFields.respond(answer.headers(), upstream.keptResponseFields(), response.getHeaders());
      if (!bodiless) {
        response.getHeaders()
            .put(HttpHeader.TRANSFER_ENCODING, HttpHeaderValue.CHUNKED);
        response.write(false, BufferUtil.EMPTY_BUFFER, onTheExchange(this::subscribeToBody, this::writeFailed));
      } else if (move(BrokeredOutcome.HEAD, DONE)) {
        ending = this::writeTheEnd;
      }
    } finally {
      unlockAndEnd(Runnable::run);
    }
  }

  private void writeTheEnd() {
    response.write(true, BufferUtil.EMPTY_BUFFER, lastWrite());
  }

  private void unlockAndEnd(Executor endsOn) {
    Runnable due = null;
    if (jetty.getHoldCount() == 1) {
      due = ending;
      ending = null;
    }
    jetty.unlock();
    if (due != null) {
      Runnable decided = due;
      completingJettyOnaThrow(() -> endsOn.execute(() -> completingJettyOnaThrow(decided)));
    }
  }

  private void completingJettyOnaThrow(Runnable written) {
    try {
      written.run();
    } catch (Throwable unexpected) {
      LaunchCleanup.releaseOnto(unexpected, () -> completeJetty(callback -> callback.failed(new LineWrittenException(null))));
      throw unexpected;
    }
  }

  private boolean requestEnded() {
    return upload.ended() || !chunked() && request.getLength() <= 0;
  }

  private boolean chunked() {
    return request.getHeaders()
        .contains(HttpHeader.TRANSFER_ENCODING);
  }

  private void subscribeToBody() {
    owed = true;
    awaitTheNextBatch();
    awaitSilence();
    if (outcome.get() != BrokeredOutcome.HEAD) {
      return;
    }
    Flow.Publisher<List<ByteBuffer>> published = heldBody;
    heldBody = null;
    inHook(() -> published.subscribe(new Flow.Subscriber<>() {
      @Override
      public void onSubscribe(Flow.Subscription offered) {
        if (offered != null && given.compareAndSet(null, offered)) {
          events.add(BrokeredExchange.this::subscribed);
          return;
        }
        if (offered != null) {
          cancelSubscription(offered);
        }
      }

      @Override
      public void onNext(List<ByteBuffer> batch) {
        events.add(() -> batch(batch));
      }

      @Override
      public void onError(Throwable failure) {
        events.add(BrokeredExchange.this::hookFailed);
      }

      @Override
      public void onComplete() {
        events.add(BrokeredExchange.this::bodyComplete);
      }
    }));
  }

  private void subscribed() {
    subscription = given.get();
    requestBatch();
  }

  private void requestBatch() {
    owed = true;
    awaitTheNextBatch();
    awaitSilence();
    if (outcome.get() != BrokeredOutcome.HEAD) {
      return;
    }
    inHook(() -> subscription.request(1));
  }

  private void batch(List<ByteBuffer> batch) {
    if (!owed || subscription == null) {
      hookFailed();
      return;
    }
    owed = false;
    takeTheGapBack();
    takeTheSilenceBack();
    ByteBuffer copy = answerOf(() -> copied(batch));
    if (copy == null) {
      hookFailed();
      return;
    }
    if (copy.hasRemaining()) {
      betweenLines = copy.get(copy.limit() - 1) == LINE_FEED;
    }
    if (writing) {
      heldBatch = Optional.of(copy);
      return;
    }
    write(copy, this::batchWritten);
  }

  private void write(ByteBuffer bytes, Runnable written) {
    writing = true;
    jetty.lock();
    try {
      if (outcome.get() == BrokeredOutcome.HEAD) {
        response.write(false, bytes, onTheExchange(written, this::writeFailed));
      }
    } finally {
      unlockAndEnd(Runnable::run);
    }
  }

  private void awaitSilence() {
    takeTheSilenceBack();
    if (silenceLine.isPresent()) {
      long awaited = silences;
      silenceTimer = timer(() -> {
        exchanges.beforeDecision(BrokeredState.SILENCE_PASSED);
        events.add(() -> writeTheLine(awaited));
      }, silence);
    }
  }

  private void takeTheSilenceBack() {
    silences++;
    cancel(silenceTimer);
  }

  private void writeTheLine(long awaited) {
    if (awaited == silences && owed && !writing && !bodyEnded && betweenLines) {
      write(silenceLine.orElseThrow()
          .duplicate(), this::lineWritten);
    }
  }

  private void lineWritten() {
    writing = false;
    if (heldBatch.isPresent()) {
      ByteBuffer held = heldBatch.get();
      heldBatch = Optional.empty();
      write(held, this::batchWritten);
    } else if (bodyEnded) {
      endBody();
    } else {
      awaitSilence();
    }
  }

  private void batchWritten() {
    writing = false;
    if (bodyEnded) {
      endBody();
    } else {
      requestBatch();
    }
  }

  private static ByteBuffer copied(List<ByteBuffer> batch) {
    long length = 0;
    for (ByteBuffer buffer : batch) {
      length += buffer.remaining();
    }
    ByteBuffer copy = ByteBuffer.allocate(Math.toIntExact(length));
    for (ByteBuffer buffer : batch) {
      copy.put(buffer.duplicate());
    }
    return copy.flip();
  }

  private void bodyComplete() {
    takeTheGapBack();
    takeTheSilenceBack();
    if (subscription == null || bodyEnded) {
      hookFailed();
      return;
    }
    bodyEnded = true;
    if (!writing) {
      endBody();
    }
  }

  private void endBody() {
    jetty.lock();
    try {
      if (move(BrokeredOutcome.HEAD, DONE)) {
        ending = this::writeTheEnd;
      }
    } finally {
      unlockAndEnd(Runnable::run);
    }
  }

  private Callback lastWrite() {
    return Callback.from(
        () -> completeJetty(Callback::succeeded),
        failure -> completeJetty(callback -> callback.failed(new LineWrittenException(null)))
    );
  }

  private Callback onTheExchange(Runnable written, Runnable failed) {
    return Callback.from(() -> events.add(written), failure -> events.add(failed));
  }

  private void writeFailed() {
    decide(null, closedOrGone());
  }

  private void hookFailed() {
    decide(
        new BrokeredOutcome(BrokeredState.FAILED, HttpStatus.BAD_GATEWAY_502, RefusalReason.BROKERED_FAILED),
        new BrokeredOutcome(BrokeredState.CUT, 0, RefusalReason.BROKERED_STOPPED)
    );
  }

  private void answerTimedOut() {
    decide(new BrokeredOutcome(BrokeredState.TIMED_OUT, HttpStatus.GATEWAY_TIMEOUT_504, RefusalReason.BROKERED_TIMED_OUT), null,
        this::onaThreadOfItsOwn);
  }

  private void awaitTheNextBatch() {
    Object gap = new Object();
    waitForTheGap(gap);
    gapTimer = timer(() -> gapTimedOut(gap), upstream.bodyGapTimeout());
  }

  private void takeTheGapBack() {
    waitForTheGap(null);
  }

  private void waitForTheGap(Object gap) {
    cancel(gapTimer);
    jetty.lock();
    try {
      openGap = gap;
    } finally {
      unlockAndEnd(Runnable::run);
    }
  }

  private void gapTimedOut(Object gap) {
    exchanges.beforeDecision(BrokeredState.GAP_PASSED);
    jetty.lock();
    try {
      if (openGap == gap) {
        decide(null, new BrokeredOutcome(BrokeredState.CUT, 0, RefusalReason.BROKERED_GAP));
      }
    } finally {
      unlockAndEnd(this::onaThreadOfItsOwn);
    }
  }

  private void onaThreadOfItsOwn(Runnable timedOut) {
    exchanges.start("timeout", timedOut);
  }

  void uploadTooLarge() {
    decide(
        new BrokeredOutcome(BrokeredState.TOO_LARGE, HttpStatus.PAYLOAD_TOO_LARGE_413, RefusalReason.BROKERED_TOO_LARGE),
        new BrokeredOutcome(BrokeredState.CUT, 0, RefusalReason.BROKERED_TOO_LARGE)
    );
  }

  void uploadSilent() {
    decide(
        new BrokeredOutcome(BrokeredState.UPLOAD_IDLE, HttpStatus.REQUEST_TIMEOUT_408, RefusalReason.BROKERED_UPLOAD_IDLE),
        new BrokeredOutcome(BrokeredState.CUT, 0, RefusalReason.BROKERED_UPLOAD_IDLE)
    );
  }

  void uploadGone() {
    decide(closedOrGone(), closedOrGone());
  }

  private void connectionFailed() {
    if (exchanges.closing() && !jetty.isHeldByCurrentThread()) {
      exchanges.closeEvery();
      return;
    }
    decide(closedOrGone(), closedOrGone());
  }

  private BrokeredOutcome closedOrGone() {
    return new BrokeredOutcome(exchanges.closing() ? BrokeredState.CLOSED : BrokeredState.GONE, 0, "");
  }

  private void decide(BrokeredOutcome beforeHead, BrokeredOutcome afterHead) {
    decide(beforeHead, afterHead, Runnable::run);
  }

  private void decide(BrokeredOutcome beforeHead, BrokeredOutcome afterHead, Executor endsOn) {
    jetty.lock();
    try {
      if (beforeHead != null && move(BrokeredOutcome.WAITING, beforeHead)) {
        ending = () -> refuse(beforeHead);
        interruptTheOthers();
      } else if (afterHead != null && move(BrokeredOutcome.HEAD, afterHead)) {
        ending = () -> cut(afterHead);
        interruptTheOthers();
      }
    } finally {
      unlockAndEnd(endsOn);
    }
  }

  private boolean move(BrokeredOutcome from, BrokeredOutcome to) {
    exchanges.beforeDecision(to.state());
    return transition(from, to);
  }

  private boolean transition(BrokeredOutcome from, BrokeredOutcome to) {
    boolean moved = outcome.compareAndSet(from, to);
    if (moved && to.settled()) {
      events.add(WOKEN);
      upload.wake();
    }
    return moved;
  }

  private void refuse(BrokeredOutcome decided) {
    cancel(answerTimer);
    if (endedByTheConnection(decided)) {
      line.unanswered(subject, line.unwritten());
      completeJetty(callback -> callback.failed(ended(decided)));
      return;
    }
    line.refused(subject, decided.status() + " " + decided.words());
    SandboxRefusal.endConnectionUnread(response, lastWrite(), decided.status());
  }

  private void cut(BrokeredOutcome decided) {
    cancel(gapTimer);
    line.failedAfterHead(subject, endedByTheConnection(decided) ? line.unwritten() : decided.words());
    completeJetty(callback -> callback.failed(ended(decided)));
  }

  private static boolean endedByTheConnection(BrokeredOutcome decided) {
    return decided.state() == BrokeredState.GONE || decided.state() == BrokeredState.CLOSED;
  }

  private static RuntimeException ended(BrokeredOutcome decided) {
    return decided.state() == BrokeredState.CLOSED ? new SandboxProxyClosedException() : new LineWrittenException(null);
  }

  private void completeJetty(Consumer<Callback> completion) {
    if (!completed.compareAndSet(false, true)) {
      return;
    }
    try {
      completion.accept(jettyCallback);
    } finally {
      events.add(WOKEN);
      partEnded();
    }
  }

  private void finish() {
    synchronized (interrupts) {
      finishing = true;
    }
    Thread.interrupted();
    finished = true;
    LaunchCleanup.runEach(
        this::abandonAnUntakenAnswer,
        this::discardTheHeldBody,
        this::cancelTheGivenSubscription,
        () -> cancel(answerTimer),
        () -> cancel(gapTimer),
        () -> cancel(silenceTimer)
    );
  }

  private void abandonAnUntakenAnswer() {
    if (future != null && !responseTaken) {
      abandon();
    }
  }

  private void discardTheHeldBody() {
    if (heldBody != null) {
      discardBody(heldBody);
      heldBody = null;
    }
  }

  private void cancelTheGivenSubscription() {
    Flow.Subscription offered = given.getAndSet(FINISHED);
    if (offered != null && outcome.get()
        .state() != BrokeredState.DONE) {
      inHook(offered::cancel);
    }
  }

  private void abandon() {
    inHook(() -> future.cancel(true));
    boolean answeredAlready;
    synchronized (this) {
      abandoned = true;
      answeredAlready = answered;
    }
    if (answeredAlready) {
      discard(future);
    }
  }

  private void discard(CompletableFuture<BrokeredResponse> late) {
    BrokeredResponse answer = answerOf(() -> late.isDone() && !late.isCompletedExceptionally() ? late.getNow(null) : null);
    if (answer != null) {
      discardBody(answer.body());
    }
  }

  private void discardBody(Flow.Publisher<List<ByteBuffer>> discarded) {
    inHook(() -> discarded.subscribe(new BrokeredDiscard(this::cancelSubscription)));
  }

  private void cancelSubscription(Flow.Subscription offered) {
    if (exchanges.owns(Thread.currentThread())) {
      inHook(offered::cancel);
      return;
    }
    exchanges.startCounted("discard", live, () -> inHook(offered::cancel));
  }

  void startUpload(Runnable pump) {
    synchronized (this) {
      if (parts > 0) {
        parts++;
        exchanges.start("upload", () -> upload(pump));
        return;
      }
    }
    exchanges.startCounted("upload", live, pump);
  }

  private void upload(Runnable pump) {
    exchanges.beforeDecision(BrokeredState.UPLOADING);
    uploadThread = Thread.currentThread();
    if (settled()) {
      Thread.currentThread()
          .interrupt();
    }
    try {
      pump.run();
    } finally {
      partEnded();
    }
  }

  void failUpload(Runnable onError) {
    synchronized (interrupts) {
      uploadRetired = true;
    }
    Thread.interrupted();
    inHook(onError);
  }

  void startLateHookThread(Runnable hookCode) {
    exchanges.startCounted("refusal", live, () -> inHook(hookCode));
  }

  boolean settled() {
    return outcome.get()
        .settled();
  }

  <T> T underTheLock(Supplier<T> call) {
    jetty.lock();
    try {
      return call.get();
    } finally {
      unlockAndEnd(Runnable::run);
    }
  }

  boolean inHook(Runnable hookCode) {
    try {
      hookCode.run();
      return true;
    } catch (Throwable failure) {
      hookFailed();
      return false;
    }
  }

  private static <T> T answerOf(HookCall<T> hookCode) {
    try {
      return hookCode.call();
    } catch (Throwable failure) {
      return null;
    }
  }

  private void interruptTheOthers() {
    Thread deciding = Thread.currentThread();
    synchronized (interrupts) {
      Thread uploading = uploadThread;
      if (uploading != null && uploading != deciding && !uploadRetired) {
        uploading.interrupt();
      }
      Thread exchanging = exchangeThread;
      if (exchanging != null && exchanging != deciding && !finishing) {
        exchanging.interrupt();
      }
    }
  }

  private Scheduler.Task timer(Runnable task, Duration after) {
    try {
      return scheduler.schedule(task, after);
    } catch (RejectedExecutionException stopped) {
      decide(closedOrGone(), closedOrGone());
      return null;
    }
  }

  private static void cancel(Scheduler.Task timer) {
    if (timer != null) {
      timer.cancel();
    }
  }

  private void partEnded() {
    boolean last;
    synchronized (this) {
      parts--;
      last = parts == 0;
    }
    if (last) {
      exchanges.released(this);
      live.ended();
    }
  }
}
