package dev.kobun.security;

import javax.crypto.SecretKey;

/** Replace the in-memory implementation with a remote KMS in a later stage. */
public interface KeyManagement {
    record WrappedKey(String keyId, Gcm.Sealed sealed) {}

    WrappedKey wrap(SecretKey dataKey, String context);

    SecretKey unwrap(WrappedKey wrappedKey, String context);

    String rotate();

    String activeKeyId();

    void retire(String keyId);
}
