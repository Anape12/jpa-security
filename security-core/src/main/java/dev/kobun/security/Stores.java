package dev.kobun.security;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

/** Two independent DB connections: data DB and restricted mapping vault. */
final class Stores implements AutoCloseable {

    record Mapping(String id, String token, KeyManagement.WrappedKey key, long revision) {
        Mapping(String id, String token, KeyManagement.WrappedKey key) {
            this(id, token, key, 0);
        }
    }

    final Connection data;
    final Connection vault;

    Stores(Connection data, Connection vault) throws SQLException {
        this.data = data;
        this.vault = vault;
        if (data == vault || !data.getAutoCommit() || !vault.getAutoCommit()) {
            throw new SQLException("Use independent auto-commit connections owned by this service");
        }
    }

    void insertPayload(String token, Gcm.Sealed payload) throws SQLException {
        try (
            var s = data.prepareStatement(
                "INSERT INTO payloads (token, nonce, ciphertext) VALUES (?, ?, ?)"
            )
        ) {
            s.setString(1, token);
            s.setString(2, payload.nonce());
            s.setString(3, payload.ciphertext());
            s.executeUpdate();
        }
    }

    Gcm.Sealed payload(String token) throws SQLException {
        try (
            var s = data.prepareStatement("SELECT nonce, ciphertext FROM payloads WHERE token=?")
        ) {
            s.setString(1, token);
            try (var rows = s.executeQuery()) {
                if (!rows.next()) throw new NoSuchElementException("Payload not found");
                return new Gcm.Sealed(rows.getString(1), rows.getString(2));
            }
        }
    }

    void deletePayload(String token) throws SQLException {
        try (var s = data.prepareStatement("DELETE FROM payloads WHERE token=?")) {
            s.setString(1, token);
            s.executeUpdate();
        }
    }

    void insertMapping(Mapping m) throws SQLException {
        try (
            var s = vault.prepareStatement(
                "INSERT INTO mappings (record_id, token, key_id, key_nonce, wrapped_key) VALUES (?, ?, ?, ?, ?)"
            )
        ) {
            s.setString(1, m.id());
            s.setString(2, m.token());
            s.setString(3, m.key().keyId());
            s.setString(4, m.key().sealed().nonce());
            s.setString(5, m.key().sealed().ciphertext());
            s.executeUpdate();
        }
    }

    Mapping mapping(String id) throws SQLException {
        try (var s = vault.prepareStatement("SELECT * FROM mappings WHERE record_id=?")) {
            s.setString(1, id);
            try (var rows = s.executeQuery()) {
                if (!rows.next()) throw new NoSuchElementException("Record not found");
                return readMapping(rows);
            }
        }
    }

    List<Mapping> mappings() throws SQLException {
        var result = new ArrayList<Mapping>();
        try (
            var s = vault.createStatement();
            var rows = s.executeQuery("SELECT * FROM mappings ORDER BY record_id")
        ) {
            while (rows.next()) result.add(readMapping(rows));
        }
        return result;
    }

    private static Mapping readMapping(java.sql.ResultSet rows) throws SQLException {
        return new Mapping(
            rows.getString("record_id"),
            rows.getString("token"),
            new KeyManagement.WrappedKey(
                rows.getString("key_id"),
                new Gcm.Sealed(rows.getString("key_nonce"), rows.getString("wrapped_key"))
            ),
            rows.getLong("revision")
        );
    }

    /**
     * All mapping switches commit together, after replacement payloads are durable.
     */
    void replaceMappings(List<Mapping> replacements) throws SQLException {
        vault.setAutoCommit(false);
        try (
            var s = vault.prepareStatement(
                "UPDATE mappings SET token=?, key_id=?, key_nonce=?, wrapped_key=?, revision=revision+1 WHERE record_id=? AND revision=?"
            )
        ) {
            for (var m : replacements) {
                s.setString(1, m.token());
                s.setString(2, m.key().keyId());
                s.setString(3, m.key().sealed().nonce());
                s.setString(4, m.key().sealed().ciphertext());
                s.setString(5, m.id());
                s.setLong(6, m.revision());
                if (s.executeUpdate() != 1) throw new java.sql.SQLTransactionRollbackException(
                    "Concurrent modification or mapping disappeared"
                );
            }
            vault.commit();
        } catch (SQLException | RuntimeException e) {
            try {
                vault.rollback();
            } catch (SQLException rollback) {
                e.addSuppressed(rollback);
            }
            throw e;
        } finally {
            vault.setAutoCommit(true);
        }
    }

    void deleteMapping(Mapping mapping) throws SQLException {
        try (
            var s = vault.prepareStatement("DELETE FROM mappings WHERE record_id=? AND revision=?")
        ) {
            s.setString(1, mapping.id());
            s.setLong(2, mapping.revision());
            if (s.executeUpdate() != 1) throw new java.sql.SQLTransactionRollbackException(
                "Concurrent modification or mapping disappeared"
            );
        }
    }

    @Override
    public void close() throws SQLException {
        try {
            data.close();
        } finally {
            vault.close();
        }
    }
}
