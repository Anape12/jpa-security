package dev.kobun.security;

import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.util.UUID;

final class TestSupport {

    private TestSupport() {}

    static String sampleCustomer() throws Exception {
        try (var input = TestSupport.class.getResourceAsStream("/demo/customer-profile.txt")) {
            if (input == null) throw new IllegalStateException("Missing test fixture");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8)
                .replace("\r\n", "\n")
                .stripTrailing();
        }
    }

    static SecurityService inMemory() throws Exception {
        var data = DriverManager.getConnection("jdbc:h2:mem:data_" + UUID.randomUUID());
        var vault = DriverManager.getConnection("jdbc:h2:mem:vault_" + UUID.randomUUID());
        JdbcSchema.initialize(data, vault);
        return new SecurityService(data, vault, new InMemoryKeyManagement());
    }
}
