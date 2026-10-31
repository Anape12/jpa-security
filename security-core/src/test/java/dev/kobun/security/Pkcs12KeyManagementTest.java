package dev.kobun.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class Pkcs12KeyManagementTest {

    @TempDir
    Path directory;

    private char[] password() {
        return "temporary-test-password-only".toCharArray();
    }

    @Test
    void reopenPreservesVersionsAndRetirement() throws Exception {
        Path file = directory.resolve("keys.p12");
        var dek = Gcm.newKey();
        KeyManagement.WrappedKey old, current;
        String oldId, newId;
        try (var keys = Pkcs12KeyManagement.create(file, password())) {
            oldId = keys.activeKeyId();
            old = keys.wrap(dek, "customer");
            newId = keys.rotate();
            current = keys.wrap(dek, "customer");
            assertNotEquals(oldId, newId);
        }
        try (var keys = Pkcs12KeyManagement.open(file, password())) {
            assertEquals(newId, keys.activeKeyId());
            assertArrayEquals(dek.getEncoded(), keys.unwrap(old, "customer").getEncoded());
            assertArrayEquals(dek.getEncoded(), keys.unwrap(current, "customer").getEncoded());
            assertThrows(SecurityException.class, () -> keys.unwrap(current, "other-customer"));
            assertThrows(IllegalArgumentException.class, () -> keys.retire(newId));
            keys.retire(oldId);
        }
        try (var keys = Pkcs12KeyManagement.open(file, password())) {
            assertThrows(SecurityException.class, () -> keys.unwrap(old, "customer"));
            assertArrayEquals(dek.getEncoded(), keys.unwrap(current, "customer").getEncoded());
        }
    }

    @Test
    void wrongPasswordMissingFileAndDuplicateCreationFailClosed() throws Exception {
        Path file = directory.resolve("keys.p12");
        assertThrows(java.io.IOException.class, () -> Pkcs12KeyManagement.open(file, password()));
        assertFalse(Files.exists(file));
        try (var keys = Pkcs12KeyManagement.create(file, password())) {
            assertThrows(java.io.IOException.class, () ->
                Pkcs12KeyManagement.open(file, password())
            );
        }
        byte[] before = Files.readAllBytes(file);
        assertThrows(java.io.IOException.class, () ->
            Pkcs12KeyManagement.open(file, "incorrect-password-only".toCharArray())
        );
        assertThrows(java.io.IOException.class, () -> Pkcs12KeyManagement.create(file, password()));
        assertArrayEquals(before, Files.readAllBytes(file));
        try (var keys = Pkcs12KeyManagement.open(file, password())) {
            assertNotNull(keys.activeKeyId());
        }
    }

    @Test
    void corruptedFileIsNotReplaced() throws Exception {
        Path file = directory.resolve("broken.p12");
        Files.writeString(file, "not-a-keystore");
        assertThrows(java.io.IOException.class, () -> Pkcs12KeyManagement.open(file, password()));
        assertEquals("not-a-keystore", Files.readString(file));
    }

    @Test
    void closedProviderRejectsUse() throws Exception {
        var keys = Pkcs12KeyManagement.create(directory.resolve("keys.p12"), password());
        keys.close();
        keys.close();
        assertThrows(IllegalStateException.class, keys::rotate);
        assertThrows(IllegalStateException.class, keys::activeKeyId);
    }

    @Test
    void failedAtomicReplacementDoesNotChangeTheActiveKey() throws Exception {
        Path file = directory.resolve("keys.p12");
        Path backup = directory.resolve("backup.p12");
        try (var keys = Pkcs12KeyManagement.create(file, password())) {
            String active = keys.activeKeyId();
            var dek = Gcm.newKey();
            var wrapped = keys.wrap(dek, "customer");
            Files.move(file, backup);
            Files.createDirectory(file);
            try {
                assertThrows(IllegalStateException.class, keys::rotate);
                assertEquals(active, keys.activeKeyId());
                assertArrayEquals(dek.getEncoded(), keys.unwrap(wrapped, "customer").getEncoded());
            } finally {
                Files.delete(file);
                Files.move(backup, file);
            }
        }
        try (var keys = Pkcs12KeyManagement.open(file, password())) {
            assertNotNull(keys.activeKeyId());
        }
    }
}
