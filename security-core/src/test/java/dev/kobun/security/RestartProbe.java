package dev.kobun.security;

import java.nio.file.Files;
import java.nio.file.Path;

/** A fresh JVM for every phase; never uses static/in-memory keys from the test runner. */
public final class RestartProbe {

    public static void main(String[] args) throws Exception {
        Path directory = Path.of(args[1]);
        Path keyFile = directory.resolve("keys.p12");
        Path state = directory.resolve("record-id.txt");
        String customer = TestSupport.sampleCustomer();
        char[] password = "temporary-process-test-password".toCharArray();
        try (
            var keys = args[0].equals("write")
                ? Pkcs12KeyManagement.create(keyFile, password)
                : Pkcs12KeyManagement.open(keyFile, password);
            var service = SecurityService.connect(
                MySqlTestSupport.source("security_data", false),
                MySqlTestSupport.source("security_vault", false),
                keys
            )
        ) {
            if (args[0].equals("write")) {
                Files.writeString(state, service.create(customer));
            } else {
                String id = Files.readString(state);
                if (args[0].equals("rotate")) {
                    check(customer.equals(service.read(id)));
                    var before = service
                        .inspect()
                        .stream()
                        .filter(v -> v.id().equals(id))
                        .findFirst()
                        .orElseThrow();
                    service.rotateB();
                    var after = service
                        .inspect()
                        .stream()
                        .filter(v -> v.id().equals(id))
                        .findFirst()
                        .orElseThrow();
                    check(before.ciphertext().equals(after.ciphertext()));
                    check(before.token().equals(after.token()));
                    service.retireKey(before.keyId());
                    service.rotateA();
                    service.update(id, customer.replace("年齢：30", "年齢：31"));
                } else if (args[0].equals("verify")) {
                    check(customer.replace("年齢：30", "年齢：31").equals(service.read(id)));
                    service.delete(id);
                } else if (args[0].equals("deleted")) {
                    try {
                        service.read(id);
                        throw new AssertionError("Deleted record was readable");
                    } catch (java.util.NoSuchElementException expected) {
                        /* expected */
                    }
                } else throw new IllegalArgumentException("Unknown probe phase");
            }
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
        System.out.println("Probe completed: " + args[0]);
    }

    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("Persistence invariant failed");
    }
}
