package dev.kobun.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SecurityServiceTest {

    @Test
    void realisticCustomerFieldsSurviveStorageAndBothRotations() throws Exception {
        String customer = TestSupport.sampleCustomer();
        var expected = List.of(
            "氏名：山田太郎",
            "年齢：30",
            "住所：東京都中央区",
            "電話番号：123-4567-8901",
            "クレジットカード：1234-5678-9012",
            "セキュリティコード：123"
        );
        assertEquals(expected, customer.lines().toList());
        try (var s = TestSupport.inMemory()) {
            String id = s.create(customer);
            assertEquals(expected, s.read(id).lines().toList());
            s.rotateB();
            assertEquals(expected, s.read(id).lines().toList());
            s.rotateA();
            assertEquals(expected, s.read(id).lines().toList());
        }
    }

    @Test
    void unicodeEmptyAndLongTextRoundTrip() throws Exception {
        try (var s = TestSupport.inMemory()) {
            for (String text : List.of("", "こだま-かもめ 🌸\n秘密\u0000", "長文".repeat(100_000)))
                assertEquals(text, s.read(s.create(text)));
            assertThrows(NullPointerException.class, () -> s.create(null));
            assertThrows(NoSuchElementException.class, () -> s.read("unknown"));
        }
    }

    @Test
    void samePlaintextGetsIndependentTokensNoncesAndCiphertexts() throws Exception {
        try (var s = TestSupport.inMemory()) {
            s.create(TestSupport.sampleCustomer());
            s.create(TestSupport.sampleCustomer());
            var rows = s.inspect();
            assertNotEquals(rows.get(0).token(), rows.get(1).token());
            assertNotEquals(rows.get(0).nonce(), rows.get(1).nonce());
            assertNotEquals(rows.get(0).ciphertext(), rows.get(1).ciphertext());
        }
    }

    @Test
    void bRewrapsKeysWithoutChangingAnyPayloadBytes() throws Exception {
        try (var s = TestSupport.inMemory()) {
            String first = TestSupport.sampleCustomer();
            String second = first
                .replace("山田太郎", "佐藤花子")
                .replace("年齢：30", "年齢：28")
                .replace("東京都中央区", "大阪府大阪市");
            var ids = List.of(s.create(first), s.create(second));
            var before = s.inspect();
            assertThrows(IllegalStateException.class, () -> s.retireKey(before.getFirst().keyId()));
            var result = s.rotateB();
            var after = s.inspect();
            assertEquals(0, result.payloadWrites());
            assertEquals(2, result.mappingWrites());
            for (int i = 0; i < before.size(); i++) {
                assertEquals(before.get(i).id(), after.get(i).id());
                assertEquals(before.get(i).token(), after.get(i).token());
                assertEquals(before.get(i).nonce(), after.get(i).nonce());
                assertEquals(before.get(i).ciphertext(), after.get(i).ciphertext());
                assertNotEquals(before.get(i).keyId(), after.get(i).keyId());
            }
            s.retireKey(before.getFirst().keyId());
            assertEquals(first, s.read(ids.get(0)));
            assertEquals(second, s.read(ids.get(1)));
            assertThrows(IllegalStateException.class, () -> s.retireKey(after.getFirst().keyId()));
        }
    }

    @Test
    void aChangesTokensAndPayloadsButKeepsPublicIds() throws Exception {
        try (var f = new Fixture()) {
            String customer = TestSupport.sampleCustomer();
            String id = f.service.create(customer);
            var before = f.service.inspect().getFirst();
            var result = f.service.rotateA();
            var after = f.service.inspect().getFirst();
            assertEquals(id, after.id());
            assertNotEquals(before.token(), after.token());
            assertNotEquals(before.nonce(), after.nonce());
            assertNotEquals(before.ciphertext(), after.ciphertext());
            assertEquals(customer, f.service.read(id));
            assertEquals(1, result.payloadWrites());
            try (
                var q = f.data.createStatement();
                var rows = q.executeQuery("SELECT COUNT(*) FROM payloads")
            ) {
                rows.next();
                assertEquals(2, rows.getInt(1));
            }
        }
    }

    @Test
    void repeatedRotationsAndEmptyDatabaseWork() throws Exception {
        try (var s = TestSupport.inMemory()) {
            assertEquals(0, s.rotateA().records());
            assertEquals(0, s.rotateB().records());
            String id = s.create("保つ");
            for (int i = 0; i < 5; i++) {
                s.rotateA();
                s.rotateB();
                assertEquals("保つ", s.read(id));
            }
        }
    }

    @Test
    void modifiedPayloadIsRejected() throws Exception {
        try (var f = new Fixture()) {
            String id = f.service.create("本文");
            var row = f.service.inspect().getFirst();
            byte[] bytes = Base64.getDecoder().decode(row.ciphertext());
            bytes[0] ^= 1;
            try (var q = f.data.prepareStatement("UPDATE payloads SET ciphertext=?")) {
                q.setString(1, Base64.getEncoder().encodeToString(bytes));
                q.executeUpdate();
            }
            assertThrows(SecurityException.class, () -> f.service.read(id));
        }
    }

    @Test
    void swappingPayloadBetweenRecordsIsRejected() throws Exception {
        try (var f = new Fixture()) {
            String first = f.service.create("一");
            String second = f.service.create("二");
            var row = f.service.inspect().getFirst();
            try (
                var q = f.data.prepareStatement(
                    "UPDATE payloads SET nonce=?, ciphertext=? WHERE token<>?"
                )
            ) {
                q.setString(1, row.nonce());
                q.setString(2, row.ciphertext());
                q.setString(3, row.token());
                q.executeUpdate();
            }
            String target = row.id().equals(first) ? second : first;
            assertThrows(SecurityException.class, () -> f.service.read(target));
        }
    }

    @Test
    void wrongKekAndChangedContextAreRejected() {
        var keys = new InMemoryKeyManagement();
        var wrapped = keys.wrap(Gcm.newKey(), "record-1");
        assertThrows(SecurityException.class, () -> keys.unwrap(wrapped, "record-2"));
        assertThrows(SecurityException.class, () ->
            new InMemoryKeyManagement().unwrap(wrapped, "record-1")
        );
        var wrong = Gcm.newKey();
        var sealed = Gcm.seal(Gcm.newKey(), "x".getBytes(StandardCharsets.UTF_8), "ctx");
        assertThrows(SecurityException.class, () -> Gcm.open(wrong, sealed, "ctx"));
    }

    @Test
    void swappedWrappedKeyIsRejected() throws Exception {
        try (var f = new Fixture()) {
            String id = f.service.create("一");
            f.service.create("二");
            try (
                var q = f.vault.prepareStatement(
                    "UPDATE mappings SET (key_nonce, wrapped_key) = (SELECT key_nonce, wrapped_key FROM mappings WHERE record_id<>?) WHERE record_id=?"
                )
            ) {
                q.setString(1, id);
                q.setString(2, id);
                q.executeUpdate();
            }
            assertThrows(SecurityException.class, () -> f.service.read(id));
        }
    }

    @Test
    void dataDatabaseContainsNoMappingOrPlaintext() throws Exception {
        try (var f = new Fixture()) {
            String secret = TestSupport.sampleCustomer();
            String id = f.service.create(secret);
            assertCustomerIsEncryptedInBothDatabases(f, secret, id);
            f.service.rotateB();
            assertCustomerIsEncryptedInBothDatabases(f, secret, id);
            f.service.rotateA();
            assertCustomerIsEncryptedInBothDatabases(f, secret, id);
        }
    }

    private static void assertCustomerIsEncryptedInBothDatabases(
        Fixture f,
        String customer,
        String id
    ) throws Exception {
        String dataDump = dump(f.data);
        String vaultDump = dump(f.vault);
        for (String field : customer.lines().toList()) {
            assertFalse(
                dataDump.contains(field),
                "Plaintext field in data DB: " + field.split("：", 2)[0]
            );
            assertFalse(
                vaultDump.contains(field),
                "Plaintext field in vault DB: " + field.split("：", 2)[0]
            );
        }
        // Short numeric values can occur in random metadata; check long identifying values separately.
        for (String value : List.of(
            "山田太郎",
            "東京都中央区",
            "123-4567-8901",
            "1234-5678-9012"
        )) {
            assertFalse(dataDump.contains(value));
            assertFalse(vaultDump.contains(value));
        }
        assertFalse(dataDump.contains(id));
        assertFalse(dataDump.contains("WRAPPED_KEY"));
    }

    private static String dump(Connection connection) throws Exception {
        try (var q = connection.createStatement(); var rows = q.executeQuery("SCRIPT")) {
            var result = new StringBuilder();
            while (rows.next()) result.append(rows.getString(1));
            return result.toString();
        }
    }

    @Test
    void failedMappingBatchRollsBackAllChanges() throws Exception {
        try (var f = new Fixture()) {
            f.service.create("一");
            f.service.create("二");
            var stores = new Stores(f.data, f.vault);
            var before = stores.mappings();
            var first = before.getFirst();
            var valid = new Stores.Mapping(first.id(), UUID.randomUUID().toString(), first.key());
            var invalid = new Stores.Mapping("missing", UUID.randomUUID().toString(), first.key());
            assertThrows(java.sql.SQLException.class, () ->
                stores.replaceMappings(List.of(valid, invalid))
            );
            assertEquals(before, stores.mappings());
            assertTrue(f.vault.getAutoCommit());
        }
    }

    @Test
    void failedARotationLeavesAllOriginalRecordsReadable() throws Exception {
        try (var f = new Fixture()) {
            String a = f.service.create("一");
            String b = f.service.create("二");
            var before = f.service.inspect();
            // Block the publication step after new payloads have been staged.
            try (var q = f.vault.createStatement()) {
                q.execute(
                    "ALTER TABLE mappings ADD CONSTRAINT freeze CHECK (token IN ('" +
                        before.get(0).token() +
                        "','" +
                        before.get(1).token() +
                        "'))"
                );
            }
            assertThrows(java.sql.SQLException.class, f.service::rotateA);
            assertEquals(before, f.service.inspect());
            assertEquals("一", f.service.read(a));
            assertEquals("二", f.service.read(b));
        }
    }

    @Test
    void failedBRotationRetainsOldKeysAndMappings() throws Exception {
        try (var f = new Fixture()) {
            String id = f.service.create("本文");
            var before = f.service.inspect();
            try (var q = f.vault.createStatement()) {
                q.execute(
                    "ALTER TABLE mappings ADD CONSTRAINT freeze CHECK (key_id='" +
                        before.getFirst().keyId() +
                        "')"
                );
            }
            assertThrows(java.sql.SQLException.class, f.service::rotateB);
            assertEquals(before, f.service.inspect());
            assertEquals("本文", f.service.read(id));
        }
    }

    @Test
    void laterRotationCannotRevokeAnAlreadyStolenSnapshot() throws Exception {
        try (var f = new Fixture()) {
            String id = f.service.create("過去の秘密");
            var stores = new Stores(f.data, f.vault);
            var old = stores.mapping(id);
            var payload = stores.payload(old.token());
            var stolenDek = f.keys.unwrap(old.key(), "kobun:v1:key:" + id + ":" + old.token());
            f.service.rotateA();
            f.service.rotateB();
            f.service.retireKey(old.key().keyId());
            assertEquals(
                "過去の秘密",
                new String(
                    Gcm.open(stolenDek, payload, "kobun:v1:data:" + id + ":" + old.token()),
                    StandardCharsets.UTF_8
                )
            );
        }
    }

    private static final class Fixture implements AutoCloseable {

        final Connection data = DriverManager.getConnection(
            "jdbc:h2:mem:data_" + UUID.randomUUID()
        );
        final Connection vault = DriverManager.getConnection(
            "jdbc:h2:mem:vault_" + UUID.randomUUID()
        );
        final InMemoryKeyManagement keys = new InMemoryKeyManagement();
        final SecurityService service;

        Fixture() throws Exception {
            JdbcSchema.initialize(data, vault);
            service = new SecurityService(data, vault, keys);
        }

        @Override
        public void close() throws Exception {
            service.close();
        }
    }
}
