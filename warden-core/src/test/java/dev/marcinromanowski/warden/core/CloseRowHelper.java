package dev.marcinromanowski.warden.core;

import java.util.function.Consumer;

enum CloseRowHelper {
  WHOLE_ANSWER(SandboxProxyWrittenAnswerTest::wholeAnswer),
  ENDS(SandboxProxyWrittenAnswerTest::ends),
  SERVES_ANOTHER_REQUEST(SandboxProxyWrittenAnswerTest::servesAnotherRequest),
  SEND_UPLOAD(conversation -> SandboxProxyWrittenAnswerTest.sendUpload(
      conversation, "allowed.example", false, CloseRowHelper.UPLOAD_LARGER_THAN_ANY_SOCKET_BUFFER
  ));

  private static final int UPLOAD_LARGER_THAN_ANY_SOCKET_BUFFER = 64 * 1024 * 1024;

  private final Consumer<ProxyConversation> call;

  CloseRowHelper(Consumer<ProxyConversation> call) {
    this.call = call;
  }

  void callOn(ProxyConversation conversation) {
    call.accept(conversation);
  }
}
