package dev.kobun.security;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

/** Two independent DB connections: data DB and restricted mapping vault. */
final class Stores implements AutoCloseable {

    record Mapping(String id, String token, KeyManagement.WrappedKey key) {}

    final Connection data;
    final Connection vault;

    Stores(Connection data, Connection vault) throws SQLException {
        this.data = data;
        this.vault = vault;
        try (var s = data.createStatement()) {
            s.execute(
                "CREATE TABLE IF NOT EXISTS payloads (token VARCHAR(36) PRIMARY KEY, nonce VARCHAR(24) NOT NULL, ciphertext CLOB NOT NULL)"
            );
        }
        try (var s = vault.createStatement()) {
            s.execute(
                "CREATE TABLE IF NOT EXISTS mappings (record_id VARCHAR(36) PRIMARY KEY, token VARCHAR(36) UNIQUE NOT NULL, key_id VARCHAR(36) NOT NULL, key_nonce VARCHAR(24) NOT NULL, wrapped_key VARCHAR(128) NOT NULL)"
            );
        }
    }

    void insertPayload(String token, Gcm.Sealed payload) throws SQLException {
        try (var s = data.prepareStatement("INSERT INTO payloads VALUES (?, ?, ?)")) {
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
        try (var s = vault.prepareStatement("INSERT INTO mappings VALUES (?, ?, ?, ?, ?)")) {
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
            )
        );
    }

    /**
     * All mapping switches commit together, after replacement payloads are durable.
     */
    void replaceMappings(List<Mapping> replacements) throws SQLException {
        vault.setAutoCommit(false);
        try (
            var s = vault.prepareStatement(
                "UPDATE mappings SET token=?, key_id=?, key_nonce=?, wrapped_key=? WHERE record_id=?"
            )
        ) {
            for (var m : replacements) {
                s.setString(1, m.token());
                s.setString(2, m.key().keyId());
                s.setString(3, m.key().sealed().nonce());
                s.setString(4, m.key().sealed().ciphertext());
                s.setString(5, m.id());
                if (s.executeUpdate() != 1) throw new SQLException("Mapping disappeared");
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

    @Override
    public void close() throws SQLException {
        try {
            data.close();
        } finally {
            vault.close();
        }
    }
}
