package dev.kobun.security;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Local development provider. PKCS12 file and password must be kept outside DB storage.
 * One cooperating process owns the store; external KMS remains the production extension point.
 */
public final class Pkcs12KeyManagement implements KeyManagement, AutoCloseable {

    private final Path path;
    private final char[] password;
    private final FileChannel lockChannel;
    private final FileLock lock;
    private KeyStore store;
    private boolean closed;

    public static Pkcs12KeyManagement create(Path path, char[] password) throws IOException {
        return new Pkcs12KeyManagement(path, password, true);
    }

    public static Pkcs12KeyManagement open(Path path, char[] password) throws IOException {
        return new Pkcs12KeyManagement(path, password, false);
    }

    private Pkcs12KeyManagement(Path path, char[] password, boolean create) throws IOException {
        if (password == null || password.length < 12) throw new IllegalArgumentException(
            "Use a keystore password of at least 12 characters"
        );
        this.path = path.toAbsolutePath().normalize();
        this.password = password.clone();
        if (create) Files.createDirectories(this.path.getParent());
        lockChannel = FileChannel.open(
            this.path.resolveSibling(this.path.getFileName() + ".lock"),
            StandardOpenOption.CREATE,
            StandardOpenOption.WRITE
        );
        FileLock acquired = null;
        try {
            acquired = lockChannel.tryLock();
            if (acquired == null) throw new IOException("Keystore is already in use");
            if (create) {
                if (Files.exists(this.path)) throw new IOException(
                    "Keystore already exists; refusing to overwrite"
                );
                var initial = KeyStore.getInstance("PKCS12");
                initial.load(null, this.password);
                set(initial, "active-" + UUID.randomUUID(), Gcm.newKey());
                persist(initial);
                store = initial;
            } else {
                store = KeyStore.getInstance("PKCS12");
                try (var input = Files.newInputStream(this.path)) {
                    store.load(input, this.password);
                }
                activeAlias(store);
            }
        } catch (Exception e) {
            if (acquired != null) acquired.release();
            lockChannel.close();
            Arrays.fill(this.password, '\0');
            throw new IOException("Cannot initialize keystore; existing keys were not replaced", e);
        }
        lock = acquired;
    }

    @Override
    public synchronized WrappedKey wrap(SecretKey dataKey, String context) {
        checkOpen();
        String id = activeKeyId();
        byte[] raw = dataKey.getEncoded();
        try {
            return new WrappedKey(id, Gcm.seal(key(id), raw, context + ":" + id));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public synchronized SecretKey unwrap(WrappedKey wrapped, String context) {
        checkOpen();
        byte[] raw = Gcm.open(
            key(wrapped.keyId()),
            wrapped.sealed(),
            context + ":" + wrapped.keyId()
        );
        try {
            if (raw.length != 32) throw new SecurityException("Invalid data key");
            return new SecretKeySpec(raw, "AES");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public synchronized String activeKeyId() {
        checkOpen();
        try {
            return activeAlias(store).substring("active-".length());
        } catch (GeneralSecurityException e) {
            throw new SecurityException("Invalid keystore", e);
        }
    }

    @Override
    public synchronized String rotate() {
        checkOpen();
        try {
            var next = copy();
            String old = activeAlias(next);
            String id = UUID.randomUUID().toString();
            set(
                next,
                "key-" + old.substring("active-".length()),
                (SecretKey) next.getKey(old, password)
            );
            next.deleteEntry(old);
            set(next, "active-" + id, Gcm.newKey());
            persist(next);
            store = next;
            return id;
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Key rotation could not be persisted", e);
        }
    }

    @Override
    public synchronized void retire(String id) {
        checkOpen();
        if (activeKeyId().equals(id)) throw new IllegalArgumentException(
            "Cannot retire active key"
        );
        try {
            var next = copy();
            next.deleteEntry("key-" + id);
            persist(next);
            store = next;
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Key retirement could not be persisted", e);
        }
    }

    private SecretKey key(String id) {
        try {
            String alias = "active-" + id;
            if (!store.containsAlias(alias)) alias = "key-" + id;
            var key = store.getKey(alias, password);
            if (!(key instanceof SecretKey secret)) throw new SecurityException(
                "Key version unavailable"
            );
            return secret;
        } catch (GeneralSecurityException e) {
            throw new SecurityException("Cannot access key version", e);
        }
    }

    private static String activeAlias(KeyStore store) throws GeneralSecurityException {
        var active = Collections.list(store.aliases())
            .stream()
            .filter(a -> a.startsWith("active-"))
            .toList();
        if (active.size() != 1) throw new GeneralSecurityException(
            "Exactly one active key is required"
        );
        return active.getFirst();
    }

    private void set(KeyStore target, String alias, SecretKey key) throws GeneralSecurityException {
        var protection = new KeyStore.PasswordProtection(password);
        try {
            target.setEntry(alias, new KeyStore.SecretKeyEntry(key), protection);
        } finally {
            try {
                protection.destroy();
            } catch (javax.security.auth.DestroyFailedException e) {
                throw new GeneralSecurityException(e);
            }
        }
    }

    private KeyStore copy() throws GeneralSecurityException, IOException {
        var next = KeyStore.getInstance("PKCS12");
        next.load(null, password);
        for (String alias : Collections.list(store.aliases()))
            set(next, alias, (SecretKey) store.getKey(alias, password));
        return next;
    }

    private void persist(KeyStore next) throws GeneralSecurityException, IOException {
        Path temporary = Files.createTempFile(path.getParent(), ".keys-", ".p12");
        try {
            try (var output = Files.newOutputStream(temporary)) {
                next.store(output, password);
            }
            try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            // No non-atomic fallback: a partial replacement must never destroy the old keys.
            Files.move(
                temporary,
                path,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            );
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private void checkOpen() {
        if (closed) throw new IllegalStateException("Keystore is closed");
    }

    @Override
    public synchronized void close() throws IOException {
        if (!closed) {
            closed = true;
            Arrays.fill(password, '\0');
            store = null;
            try {
                lock.release();
            } finally {
                lockChannel.close();
            }
        }
    }
}
