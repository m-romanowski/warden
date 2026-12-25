package dev.marcinromanowski.warden.core;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

final class AnsweringProcess extends ProcessDouble {

  private final int code;
  private final String output;

  AnsweringProcess(int code, String output) {
    this.code = code;
    this.output = output;
  }

  @Override
  public OutputStream getOutputStream() {
    return OutputStream.nullOutputStream();
  }

  @Override
  public InputStream getInputStream() {
    return new ByteArrayInputStream(output.getBytes(StandardCharsets.UTF_8));
  }

  @Override
  public InputStream getErrorStream() {
    return InputStream.nullInputStream();
  }

  @Override
  public int waitFor() {
    return code;
  }

  @Override
  public int exitValue() {
    return code;
  }

  @Override
  public boolean isAlive() {
    return false;
  }

  @Override
  public void destroy() {
  }

  @Override
  public long pid() {
    return 4545;
  }
}
