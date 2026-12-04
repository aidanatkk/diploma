package org.sfera.mobile;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** AES key stays in Android Keystore. Every value uses a fresh provider IV. */
public final class VaultCrypto {
    private static final String ALIAS = "sfera.vault.v1";
    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }
    public static void ensureKey(boolean allowCreate) throws Exception {
        ensure(ALIAS, allowCreate, true);
    }
    public static void ensureLocalKey(boolean allowCreate) throws Exception {
        ensure("sfera.local.v2", allowCreate, false);
    }
    private static void ensure(String alias, boolean allowCreate, boolean authenticate) throws Exception {
        if (store().containsAlias(alias)) return;
        if (!allowCreate) throw new IllegalStateException("Vault key missing; refusing to replace it");
        KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true);
        if (authenticate) builder.setUserAuthenticationRequired(true).setUserAuthenticationValidityDurationSeconds(300);
        generator.init(builder.build());
        generator.generateKey();
    }
    private static SecretKey key(String alias) throws Exception {
        SecretKey result = (SecretKey) store().getKey(alias, null);
        if (result == null) throw new IllegalStateException("Vault key unavailable");
        return result;
    }
    public static String encrypt(String plain, String aad) throws Exception {
        return encryptWith(ALIAS, plain, aad);
    }
    public static String encryptLocal(String plain, String aad) throws Exception {
        return encryptWith("sfera.local.v2", plain, aad);
    }
    private static String encryptWith(String alias, String plain, String aad) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(alias));
        cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        byte[] encrypted = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] iv = cipher.getIV();
        if (iv.length != 12) throw new IllegalStateException("Unexpected GCM nonce length");
        byte[] envelope = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, envelope, 0, iv.length);
        System.arraycopy(encrypted, 0, envelope, iv.length, encrypted.length);
        return Base64.encodeToString(envelope, Base64.NO_WRAP);
    }
    public static String decrypt(String blob, String aad) throws Exception {
        return decryptWith(ALIAS, blob, aad);
    }
    public static String decryptLocal(String blob, String aad) throws Exception {
        return decryptWith("sfera.local.v2", blob, aad);
    }
    private static String decryptWith(String alias, String blob, String aad) throws Exception {
        byte[] envelope = Base64.decode(blob, Base64.NO_WRAP);
        if (envelope.length < 28) throw new IllegalArgumentException("Truncated record");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(alias), new GCMParameterSpec(128, Arrays.copyOfRange(envelope, 0, 12)));
        cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        return new String(cipher.doFinal(envelope, 12, envelope.length - 12), StandardCharsets.UTF_8);
    }
}
