package dev.kobun.security;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MySqlPersistenceIT {

    @TempDir
    Path directory;

    @BeforeAll
    static void provision() throws Exception {
        // Only provisioning uses admin credentials; every service operation uses DML-only users.
        JdbcSchema.initialize(
            MySqlTestSupport.source("security_data", true),
            MySqlTestSupport.source("security_vault", true)
        );
    }

    @Test
    void separateJvmProcessesCanReadRotateUpdateAndDeletePersistentData() throws Exception {
        for (String phase : new String[] { "write", "rotate", "verify", "deleted" }) {
            String executable = Path.of(
                System.getProperty("java.home"),
                "bin",
                System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java"
            ).toString();
            String classpath = System.getProperty(
                "surefire.test.class.path",
                System.getProperty("java.class.path")
            );
            Path output = directory.resolve(phase + ".log");
            var process = new ProcessBuilder(
                executable,
                "-cp",
                classpath,
                RestartProbe.class.getName(),
                phase,
                directory.toString()
            )
                .redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start();
            boolean finished = process.waitFor(60, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor();
            }
            assertTrue(finished, "Probe timed out: " + phase);
            assertEquals(0, process.exitValue(), () -> {
                try {
                    return java.nio.file.Files.readString(output);
                } catch (Exception e) {
                    return phase;
                }
            });
        }
    }

    @Test
    void databaseCredentialsCannotReadTheOtherStoreOrCreateTables() throws Exception {
        try (
            var data = MySqlTestSupport.source("security_data", false).getConnection();
            var s = data.createStatement()
        ) {
            assertThrows(java.sql.SQLException.class, () ->
                s.executeQuery("SELECT * FROM security_vault.mappings")
            );
            assertThrows(java.sql.SQLException.class, () ->
                s.execute("CREATE TABLE forbidden_table (id INT)")
            );
        }
        try (
            var vault = MySqlTestSupport.source("security_vault", false).getConnection();
            var s = vault.createStatement()
        ) {
            assertThrows(java.sql.SQLException.class, () ->
                s.executeQuery("SELECT * FROM security_data.payloads")
            );
        }
    }

    @Test
    void payloadLargerThanMysqlTextLimitSurvivesStorage() throws Exception {
        var data = MySqlTestSupport.source("security_data", false);
        var vault = MySqlTestSupport.source("security_vault", false);
        String text = "架空のお客様情報".repeat(20_000);
        try (var service = SecurityService.connect(data, vault, new InMemoryKeyManagement())) {
            String id = service.create(text);
            assertEquals(text, service.read(id));
            service.delete(id);
        }
    }
}
