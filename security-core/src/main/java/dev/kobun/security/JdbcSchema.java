package dev.kobun.security;

import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;

/** Explicit provisioning only. Runtime service connections never issue DDL. */
public final class JdbcSchema {
    private JdbcSchema() {}

    public static void initialize(DataSource data, DataSource vault) throws SQLException {
        try (var d = data.getConnection(); var v = vault.getConnection()) {
            initialize(d, v);
        }
    }

    static void initialize(Connection data, Connection vault) throws SQLException {
        String product = data.getMetaData().getDatabaseProductName();
        String text = switch (product) {
            case "MySQL" -> "LONGTEXT";
            case "H2" -> "CLOB";
            default -> throw new SQLException("Unsupported database: " + product);
        };
        try (var s = data.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS payloads (token VARCHAR(36) PRIMARY KEY, nonce VARCHAR(24) NOT NULL, ciphertext " + text + " NOT NULL)");
        }
        try (var s = vault.createStatement()) {
            s.execute("CREATE TABLE IF NOT EXISTS mappings (record_id VARCHAR(36) PRIMARY KEY, token VARCHAR(36) UNIQUE NOT NULL, key_id VARCHAR(36) NOT NULL, key_nonce VARCHAR(24) NOT NULL, wrapped_key VARCHAR(128) NOT NULL, revision BIGINT NOT NULL DEFAULT 0)");
        }
    }
}
