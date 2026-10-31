package dev.kobun.security;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Single-process experiment; synchronized methods serialize reads and
 * rotations.
 */
public final class SecurityService implements AutoCloseable {

    public record Rotation(
        String mode,
        int records,
        int payloadWrites,
        int mappingWrites,
        Duration elapsed,
        String activeKeyId
    ) {}

    public record StoredView(
        String id,
        String token,
        String keyId,
        String nonce,
        String ciphertext
    ) {}

    private final Stores stores;
    private final KeyManagement keys;

    SecurityService(Connection data, Connection vault, KeyManagement keys) throws SQLException {
        this.stores = new Stores(data, vault);
        this.keys = Objects.requireNonNull(keys);
    }

    public static SecurityService inMemory() throws SQLException {
        String suffix = UUID.randomUUID().toString();
        var data = DriverManager.getConnection("jdbc:h2:mem:data_" + suffix);
        try {
            var vault = DriverManager.getConnection("jdbc:h2:mem:vault_" + suffix);
            try {
                return new SecurityService(data, vault, new InMemoryKeyManagement());
            } catch (SQLException | RuntimeException e) {
                vault.close();
                throw e;
            }
        } catch (SQLException | RuntimeException e) {
            data.close();
            throw e;
        }
    }

    public synchronized String create(String plaintext) throws SQLException {
        Objects.requireNonNull(plaintext, "plaintext");
        String id = UUID.randomUUID().toString();
        String token = UUID.randomUUID().toString();
        var dek = Gcm.newKey();
        var wrapped = keys.wrap(dek, keyContext(id, token));
        var payload = Gcm.seal(
            dek,
            plaintext.getBytes(StandardCharsets.UTF_8),
            dataContext(id, token)
        );
        stores.insertPayload(token, payload);
        // Mapping is published only after the payload exists. Failure can leave an
        // orphan,
        // never a mapping pointing at an uncommitted replacement.
        stores.insertMapping(new Stores.Mapping(id, token, wrapped));
        return id;
    }

    public synchronized String read(String id) throws SQLException {
        var m = stores.mapping(id);
        var dek = keys.unwrap(m.key(), keyContext(m.id(), m.token()));
        return new String(
            Gcm.open(dek, stores.payload(m.token()), dataContext(m.id(), m.token())),
            StandardCharsets.UTF_8
        );
    }

    /** A: new random token, fresh DEK and payload encryption for every record. */
    public synchronized Rotation rotateA() throws SQLException {
        long start = System.nanoTime();
        var previous = stores.mappings();
        var replacements = new ArrayList<Stores.Mapping>();
        for (var old : previous) {
            var oldDek = keys.unwrap(old.key(), keyContext(old.id(), old.token()));
            byte[] plaintext = Gcm.open(
                oldDek,
                stores.payload(old.token()),
                dataContext(old.id(), old.token())
            );
            try {
                String token = UUID.randomUUID().toString();
                var dek = Gcm.newKey();
                var wrapped = keys.wrap(dek, keyContext(old.id(), token));
                stores.insertPayload(token, Gcm.seal(dek, plaintext, dataContext(old.id(), token)));
                replacements.add(new Stores.Mapping(old.id(), token, wrapped));
            } finally {
                java.util.Arrays.fill(plaintext, (byte) 0);
            }
        }
        stores.replaceMappings(replacements);
        // A crash before/during cleanup leaves obsolete encrypted rows. A production
        // implementation needs a restartable orphan collector and backup policy.
        for (var old : previous) stores.deletePayload(old.token());
        return result("A", previous.size(), previous.size(), start);
    }

    /**
     * B: rewrap DEKs with a fresh KEK, leaving tokens and payloads byte-identical.
     */
    public synchronized Rotation rotateB() throws SQLException {
        long start = System.nanoTime();
        var previous = stores.mappings();
        keys.rotate();
        var replacements = new ArrayList<Stores.Mapping>();
        for (var old : previous) {
            String context = keyContext(old.id(), old.token());
            var dek = keys.unwrap(old.key(), context);
            replacements.add(new Stores.Mapping(old.id(), old.token(), keys.wrap(dek, context)));
        }
        stores.replaceMappings(replacements);
        // Old KEKs remain available if anything failed. Retirement is explicit.
        return result("B", previous.size(), 0, start);
    }

    public synchronized void retireKey(String keyId) throws SQLException {
        if (
            stores
                .mappings()
                .stream()
                .anyMatch(m -> m.key().keyId().equals(keyId))
        ) throw new IllegalStateException("Key still referenced by live mappings");
        keys.retire(keyId);
    }

    public synchronized List<StoredView> inspect() throws SQLException {
        var result = new ArrayList<StoredView>();
        for (var m : stores.mappings()) {
            var payload = stores.payload(m.token());
            result.add(
                new StoredView(
                    m.id(),
                    m.token(),
                    m.key().keyId(),
                    payload.nonce(),
                    payload.ciphertext()
                )
            );
        }
        return List.copyOf(result);
    }

    private Rotation result(String mode, int count, int writes, long start) {
        return new Rotation(
            mode,
            count,
            writes,
            count,
            Duration.ofNanos(System.nanoTime() - start),
            keys.activeKeyId()
        );
    }

    private static String dataContext(String id, String token) {
        return "kobun:v1:data:" + id + ":" + token;
    }

    private static String keyContext(String id, String token) {
        return "kobun:v1:key:" + id + ":" + token;
    }

    @Override
    public synchronized void close() throws SQLException {
        stores.close();
    }
}
