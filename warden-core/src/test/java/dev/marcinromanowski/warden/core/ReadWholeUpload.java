package dev.marcinromanowski.warden.core;

record ReadWholeUpload(String head, String first, long firstBodyBytes, String rest) {

  static ReadWholeUpload counted(int bytes) {
    String body = "a".repeat(bytes);
    return new ReadWholeUpload(
        "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: " + bytes + "\r\n\r\n",
        body.substring(0, bytes - 1), bytes - 1L, body.substring(bytes - 1)
    );
  }

  static ReadWholeUpload chunked(int bytes) {
    return new ReadWholeUpload(
        "POST http://allowed.example/x HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n",
        Integer.toHexString(bytes) + "\r\n" + "a".repeat(bytes) + "\r\n", bytes, "0\r\n\r\n"
    );
  }

  long requestBytes() {
    return (long) head.length() + first.length() + rest.length();
  }
}
