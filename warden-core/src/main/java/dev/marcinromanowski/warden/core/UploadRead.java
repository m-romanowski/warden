package dev.marcinromanowski.warden.core;

import java.nio.ByteBuffer;

record UploadRead(UploadStep step, ByteBuffer bytes, boolean last) {

  static final UploadRead SETTLED = new UploadRead(UploadStep.SETTLED, ByteBuffer.allocate(0), false);
  static final UploadRead WAIT = new UploadRead(UploadStep.WAIT, ByteBuffer.allocate(0), false);
  static final UploadRead SILENT = new UploadRead(UploadStep.SILENT, ByteBuffer.allocate(0), false);
  static final UploadRead GONE = new UploadRead(UploadStep.GONE, ByteBuffer.allocate(0), false);
}
