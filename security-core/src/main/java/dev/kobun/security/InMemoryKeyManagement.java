package dev.kobun.security;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Demo only: key material lives only in this process, outside both databases.
 */
public final class InMemoryKeyManagement implements KeyManagement {

    private final Map<String, SecretKey> keys = new HashMap<>();
    private String active;

    public InMemoryKeyManagement() {
        rotate();
    }

    @Override
    public synchronized WrappedKey wrap(SecretKey dataKey, String context) {
        byte[] raw = dataKey.getEncoded();
        try {
            return new WrappedKey(active, Gcm.seal(keys.get(active), raw, context + ":" + active));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public synchronized SecretKey unwrap(WrappedKey wrapped, String context) {
        var key = keys.get(wrapped.keyId());
        if (key == null) throw new SecurityException("Key version unavailable");
        byte[] raw = Gcm.open(key, wrapped.sealed(), context + ":" + wrapped.keyId());
        try {
            if (raw.length != 32) throw new SecurityException("Invalid data key");
            return new SecretKeySpec(raw, "AES");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public synchronized String rotate() {
        active = UUID.randomUUID().toString();
        keys.put(active, Gcm.newKey());
        return active;
    }

    @Override
    public synchronized String activeKeyId() {
        return active;
    }

    @Override
    public synchronized void retire(String keyId) {
        if (active.equals(keyId)) throw new IllegalArgumentException("Cannot retire active key");
        keys.remove(keyId);
    }
}
