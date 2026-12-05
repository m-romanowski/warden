package dev.marcinromanowski.warden.api;

record DirectoryRename(String source, String result, String how) {

  String describe() {
    return how + " " + source + " -> the denied file lands at " + result;
  }
}
