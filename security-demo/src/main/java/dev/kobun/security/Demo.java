package dev.kobun.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.UUID;
import org.h2.jdbcx.JdbcDataSource;

/**
 * Uses synthetic data only. Never print real customer plaintext in this demo.
 */
public final class Demo {

    private Demo() {}

    public static void main(String[] args) throws Exception {
        System.setOut(new java.io.PrintStream(System.out, true, StandardCharsets.UTF_8));
        int count = args.length == 0 ? 3 : Integer.parseInt(args[0]);
        if (count < 1 || count > 100_000) throw new IllegalArgumentException(
            "Records must be 1..100000"
        );
        String sample = sampleCustomer();
        var data = new JdbcDataSource();
        data.setURL("jdbc:h2:mem:demo_data_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        var vault = new JdbcDataSource();
        vault.setURL("jdbc:h2:mem:demo_vault_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        JdbcSchema.initialize(data, vault);
        try (var service = SecurityService.connect(data, vault, new InMemoryKeyManagement())) {
            var ids = new ArrayList<String>();
            for (int i = 0; i < count; i++) ids.add(
                service.create(sample + "\n検証レコード番号：" + i)
            );
            var before = service.inspect();
            System.out.println("古文暗号化 / Java 検証デモ（終了時にDB・鍵は消えます）");
            System.out.println(
                "以下はすべて架空のテスト情報です。カード情報の実在性や決済は検証しません。"
            );
            System.out.println("登録件数: " + count);
            System.out.println(
                "データDBの例: token=" +
                    before.getFirst().token() +
                    " ciphertext=" +
                    before.getFirst().ciphertext()
            );
            System.out.println("復号の例（架空データ）:\n" + service.read(ids.getFirst()));

            var b = service.rotateB();
            var afterB = service.inspect();
            check(
                before.getFirst().ciphertext().equals(afterB.getFirst().ciphertext()),
                "B ciphertext unchanged"
            );
            check(before.getFirst().token().equals(afterB.getFirst().token()), "B token unchanged");
            service.retireKey(before.getFirst().keyId());
            report(b);

            var a = service.rotateA();
            var afterA = service.inspect();
            check(
                !afterB.getFirst().ciphertext().equals(afterA.getFirst().ciphertext()),
                "A ciphertext changes"
            );
            check(!afterB.getFirst().token().equals(afterA.getFirst().token()), "A token changes");
            report(a);
            for (int i = 0; i < ids.size(); i++) check(
                service.read(ids.get(i)).equals(sample + "\n検証レコード番号：" + i),
                "Round trip"
            );
            System.out.println("A/B更新後も全件を元のIDで復号できました。");
            System.out.println(
                "注意: 過去に盗まれたDB・対応表・鍵の組合せは、後日の更新で無効にはできません。"
            );
        }
    }

    static String sampleCustomer() throws IOException {
        try (var input = Demo.class.getResourceAsStream("/demo/customer-profile.txt")) {
            if (input == null) throw new IOException("Synthetic customer fixture is missing");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8)
                .replace("\r\n", "\n")
                .stripTrailing();
        }
    }

    private static void report(SecurityService.Rotation r) {
        System.out.printf(
            "%s方式: %d件 / 本文書込=%d / 対応表書込=%d / %.3f ms%n",
            r.mode(),
            r.records(),
            r.payloadWrites(),
            r.mappingWrites(),
            r.elapsed().toNanos() / 1_000_000.0
        );
    }

    private static void check(boolean condition, String label) {
        if (!condition) throw new IllegalStateException(label);
    }
}
