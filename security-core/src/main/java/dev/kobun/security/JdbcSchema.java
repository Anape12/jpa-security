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
        if (product.equals("MySQL")) {
            executeResource(data, "/db/mysql/001-data.sql");
            executeResource(vault, "/db/mysql/001-vault.sql");
            return;
        }
        String text = switch (product) {
            case "MySQL" -> "LONGTEXT";
            case "H2" -> "CLOB";
            default -> throw new SQLException("Unsupported database: " + product);
        };
        try (var s = data.createStatement()) {
            s.execute(
                "CREATE TABLE IF NOT EXISTS payloads (token VARCHAR(36) PRIMARY KEY, nonce VARCHAR(24) NOT NULL, ciphertext " +
                    text +
                    " NOT NULL)"
            );
        }
        try (var s = vault.createStatement()) {
            s.execute(
                "CREATE TABLE IF NOT EXISTS mappings (record_id VARCHAR(36) PRIMARY KEY, token VARCHAR(36) UNIQUE NOT NULL, key_id VARCHAR(36) NOT NULL, key_nonce VARCHAR(24) NOT NULL, wrapped_key VARCHAR(128) NOT NULL, revision BIGINT NOT NULL DEFAULT 0)"
            );
        }
    }

    private static void executeResource(Connection connection, String resource)
        throws SQLException {
        try (
            var input = JdbcSchema.class.getResourceAsStream(resource);
            var statement = connection.createStatement()
        ) {
            if (input == null) throw new SQLException("Missing schema resource: " + resource);
            statement.execute(
                new String(input.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)
            );
        } catch (java.io.IOException e) {
            throw new SQLException("Cannot read schema resource", e);
        }
    }
}
