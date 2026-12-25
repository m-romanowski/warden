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
  private static final byte[] PATH_BODY = "path not brokered by sandbox network policy\n".getBytes(StandardCharsets.UTF_8);
  private static final String CONTENT_TYPE = "text/plain;charset=utf-8";

  private SandboxRefusal() {
  }

  static void write(Request request, Response response, Callback callback) {
    response.setStatus(HttpStatus.FORBIDDEN_403);
    answer(request, response, callback, BODY);
  }

  static void writePath(Request request, Response response, Callback callback) {
    response.setStatus(HttpStatus.FORBIDDEN_403);
    answer(request, response, callback, PATH_BODY);
  }

  static void endConnection(Request request, Response response, Callback callback, int status) {
    response.setStatus(status);
    response.getHeaders()
        .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE);
    answer(request, response, callback, statusText(status));
  }

  static void endConnectionUnread(Response response, Callback callback, int status) {
    response.setStatus(status);
    response.getHeaders()
        .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE);
    written(response, callback, statusText(status));
  }

  private static byte[] statusText(int status) {
    String text = status + " " + HttpStatus.getMessage(status) + "\n";
    return text.getBytes(StandardCharsets.UTF_8);
  }

  static void answer(Request request, Response response, Callback callback, byte[] body) {
    if (HttpMethod.CONNECT.is(request.getMethod())) {
      response.getHeaders()
          .put(HttpHeader.CONNECTION, HttpHeaderValue.CLOSE);
    } else {
      request.consumeAvailable();
    }
    written(response, callback, body);
  }

  private static void written(Response response, Callback callback, byte[] body) {
    response.getHeaders()
        .put(HttpHeader.CONTENT_TYPE, CONTENT_TYPE);
    response.getHeaders()
        .put(ErrorHandler.ERROR_CACHE_CONTROL);
    response.write(true, ByteBuffer.wrap(body), callback);
  }
}
