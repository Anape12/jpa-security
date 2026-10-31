package dev.kobun.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.List;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PersistenceTest {

    @TempDir
    Path directory;

    @Test
    void fileDatabasesAndKeysSurviveReopeningWithUpdatesRotationsAndDeletion() throws Exception {
        var data = source("data");
        var vault = source("vault");
        var file = directory.resolve("keys.p12");
        char[] password = "temporary-test-password-only".toCharArray();
        JdbcSchema.initialize(data, vault);
        String id;
        String customer = TestSupport.sampleCustomer();
        List<SecurityService.StoredView> original;
        try (
            var keys = Pkcs12KeyManagement.create(file, password);
            var service = SecurityService.connect(data, vault, keys)
        ) {
            id = service.create(customer);
            original = service.inspect();
        }
        try (
            var keys = Pkcs12KeyManagement.open(file, password);
            var service = SecurityService.connect(data, vault, keys)
        ) {
            assertEquals(customer, service.read(id));
            service.rotateB();
            assertEquals(
                original.getFirst().ciphertext(),
                service.inspect().getFirst().ciphertext()
            );
            service.retireKey(original.getFirst().keyId());
        }
        try (
            var keys = Pkcs12KeyManagement.open(file, password);
            var service = SecurityService.connect(data, vault, keys)
        ) {
            assertEquals(customer, service.read(id));
            service.rotateA();
            service.update(id, customer.replace("年齢：30", "年齢：31"));
        }
        try (
            var keys = Pkcs12KeyManagement.open(file, password);
            var service = SecurityService.connect(data, vault, keys)
        ) {
            assertEquals(customer.replace("年齢：30", "年齢：31"), service.read(id));
            service.delete(id);
        }
        try (
            var keys = Pkcs12KeyManagement.open(file, password);
            var service = SecurityService.connect(data, vault, keys)
        ) {
            assertThrows(java.util.NoSuchElementException.class, () -> service.read(id));
        }
    }

    @Test
    void staleWriterCannotOverwriteNewerMapping() throws Exception {
        var data = source("data");
        var vault = source("vault");
        JdbcSchema.initialize(data, vault);
        var keys = new InMemoryKeyManagement();
        try (
            var first = SecurityService.connect(data, vault, keys);
            var second = SecurityService.connect(data, vault, keys);
            var d = data.getConnection();
            var v = vault.getConnection()
        ) {
            String id = first.create("initial");
            var stores = new Stores(d, v);
            var stale = stores.mapping(id);
            second.update(id, "latest");
            assertThrows(java.sql.SQLTransactionRollbackException.class, () ->
                stores.replaceMappings(List.of(stale))
            );
            assertThrows(java.sql.SQLTransactionRollbackException.class, () ->
                stores.deleteMapping(stale)
            );
            assertEquals("latest", first.read(id));
        }
    }

    private JdbcDataSource source(String name) {
        var source = new JdbcDataSource();
        source.setURL(
            "jdbc:h2:file:" + directory.resolve(name).toAbsolutePath().toString().replace('\\', '/')
        );
        return source;
    }
}
