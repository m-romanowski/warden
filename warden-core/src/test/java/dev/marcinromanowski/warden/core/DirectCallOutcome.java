package dev.marcinromanowski.warden.core;

record DirectCallOutcome(String label, DirectOperation operation, boolean succeeded, int errno, String message, String bytes) {

}
