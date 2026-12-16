package dev.marcinromanowski.warden.core;

sealed interface EndProof permits EndConfirmed, EndUnconfirmed {
}
