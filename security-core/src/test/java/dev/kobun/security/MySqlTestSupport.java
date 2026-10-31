package dev.kobun.security;

import com.mysql.cj.jdbc.MysqlDataSource;

final class MySqlTestSupport {

    private MySqlTestSupport() {}

    static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException(
            "Missing integration test configuration: " + name
        );
        return value;
    }

    static MysqlDataSource source(String database, boolean admin) {
        var source = new MysqlDataSource();
        source.setURL(
            required("JPA_MYSQL_HOST_URL") +
                database +
                "?allowPublicKeyRetrieval=true&useSSL=false&characterEncoding=UTF-8"
        );
        boolean data = database.equals("security_data");
        source.setUser(admin ? "root" : data ? "data_app" : "vault_app");
        source.setPassword(
            required(
                admin
                    ? "JPA_MYSQL_ADMIN_PASSWORD"
                    : data
                      ? "JPA_MYSQL_DATA_PASSWORD"
                      : "JPA_MYSQL_VAULT_PASSWORD"
            )
        );
        return source;
    }
}
