package ai.aegis.v4;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Stores a 32-byte relay secret encrypted under an app-specific Keystore key. */
final class RelaySecretStore {
    private static final String ALIAS="aegis-v4-relay-key";
    private static SecretKey key() throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(!ks.containsAlias(ALIAS)) {
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
            generator.generateKey();
        }
        return (SecretKey)ks.getKey(ALIAS,null);
    }
    static void save(Context c,byte[] secret)throws Exception {
        if(secret==null||secret.length!=32)throw new IllegalArgumentException("relay secret must be 32 bytes");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key());byte[] iv=cipher.getIV(), encrypted=cipher.doFinal(secret);
        if(iv.length!=12||encrypted.length!=48)throw new IllegalStateException("unexpected encryption format");
        AtomicFile target=new AtomicFile(new File(c.getFilesDir(),"relay-secret.enc"));FileOutputStream out=target.startWrite();
        try{out.write(1);out.write(iv);out.write(encrypted);target.finishWrite(out);}catch(Exception e){target.failWrite(out);throw e;}
    }
    static byte[] load(Context c)throws Exception {
        byte[] data=Files.readAllBytes(new File(c.getFilesDir(),"relay-secret.enc").toPath());
        if(data.length!=61||data[0]!=1)throw new IllegalArgumentException("invalid encrypted relay secret");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,data,1,12));
        byte[] secret=cipher.doFinal(data,13,48);if(secret.length!=32)throw new IllegalArgumentException("invalid relay secret");return secret;
    }
}
