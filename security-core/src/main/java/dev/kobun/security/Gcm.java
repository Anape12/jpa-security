package dev.kobun.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Standard authenticated encryption, never a word-substitution cipher. */
public final class Gcm {

    private static final SecureRandom RANDOM = new SecureRandom();

    private Gcm() {}

    public record Sealed(String nonce, String ciphertext) {
        public Sealed {
            Objects.requireNonNull(nonce);
            Objects.requireNonNull(ciphertext);
            if (
                Base64.getDecoder().decode(nonce).length != 12 ||
                Base64.getDecoder().decode(ciphertext).length < 16
            ) {
                throw new IllegalArgumentException("Invalid AES-GCM envelope");
            }
        }
    }

    public static SecretKey newKey() {
        try {
            var generator = KeyGenerator.getInstance("AES");
            generator.init(256, RANDOM);
            return generator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES unavailable", e);
        }
    }

    public static Sealed seal(SecretKey key, byte[] plaintext, String context) {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
            return new Sealed(
                Base64.getEncoder().encodeToString(nonce),
                Base64.getEncoder().encodeToString(cipher.doFinal(plaintext))
            );
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    public static byte[] open(SecretKey key, Sealed sealed, String context) {
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                new GCMParameterSpec(128, Base64.getDecoder().decode(sealed.nonce()))
            );
            cipher.updateAAD(context.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(Base64.getDecoder().decode(sealed.ciphertext()));
        } catch (GeneralSecurityException e) {
            throw new SecurityException(
                "Authentication failed: wrong key, context or altered data",
                e
            );
        }
    }
}
