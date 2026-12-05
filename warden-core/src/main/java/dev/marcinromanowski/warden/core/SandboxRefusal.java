package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpHeaderValue;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.handler.ErrorHandler;
import org.eclipse.jetty.util.Callback;

final class SandboxRefusal {

  private static final byte[] BODY = "host not allowed by sandbox network policy\n".getBytes(StandardCharsets.UTF_8);
  private static final String CONTENT_TYPE = "text/plain;charset=utf-8";

  private SandboxRefusal() {
  }

  static void write(Request request, Response response, Callback callback) {
    response.setStatus(HttpStatus.FORBIDDEN_403);
    answer(request, response, callback, BODY);
  }

  static void endConnection(Request request, Response response, Callback callback, int status) {
    response.setStatus(status);
    response.getHeaders()
        .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE);
    String text = status + " " + HttpStatus.getMessage(status) + "\n";
    answer(request, response, callback, text.getBytes(StandardCharsets.UTF_8));
  }

  static void answer(Request request, Response response, Callback callback, byte[] body) {
    if (HttpMethod.CONNECT.is(request.getMethod())) {
      response.getHeaders()
          .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE);
    } else {
      request.consumeAvailable();
    }
    response.getHeaders()
        .put(HttpHeader.CONTENT_TYPE, CONTENT_TYPE);
    response.getHeaders()
        .put(ErrorHandler.ERROR_CACHE_CONTROL);
    response.write(true, ByteBuffer.wrap(body), callback);
  }
}
