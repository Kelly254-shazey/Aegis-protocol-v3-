package ai.aegis.v4;

import android.content.Context;
import android.util.AtomicFile;
import android.util.Base64;
import org.json.JSONObject;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;

/** Explicit owner-initiated enrollment; untested and not production provisioning. */
final class Enrollment {
    private static final byte[] ED25519_SPKI_PREFIX = new byte[]{0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00};
    private static String b64(byte[] bytes) { return Base64.encodeToString(bytes,Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING); }
    private static X509Certificate certificate(String pem) throws Exception {
        return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
    }
    static String enroll(Context context, String origin, String token, char[] password) throws Exception {
        if(token==null || !token.matches("[A-Za-z0-9_-]{43}") || Base64.decode(token,Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING).length!=32)
            throw new IllegalArgumentException("invalid enrollment token");
        if(password==null || password.length<8)throw new IllegalArgumentException("identity password must contain at least eight characters");
        URL base=new URL(origin);
        if(!"https".equals(base.getProtocol()) || base.getHost().isEmpty() || base.getUserInfo()!=null || base.getQuery()!=null || base.getRef()!=null || !(base.getPath().isEmpty() || "/".equals(base.getPath())))
            throw new IllegalArgumentException("enrollment URL must be a plain HTTPS origin");
        File identity=new File(context.getFilesDir(),"identity.p12");
        if(identity.exists())throw new IllegalStateException("identity already exists; refusing replacement");
        byte[] config=Files.readAllBytes(new File(context.getFilesDir(),"home.json").toPath());
        if(config.length>65536)throw new IllegalArgumentException("configuration too large");
        JSONObject json=new JSONObject(new String(config,StandardCharsets.UTF_8));
        X509Certificate httpsCA=certificate(json.getString("status_https_ca_pem"));
        X509Certificate deviceCA=certificate(json.getString("device_ca_pem"));
        httpsCA.checkValidity();deviceCA.checkValidity();
        if(deviceCA.getBasicConstraints()<0 || deviceCA.getKeyUsage()==null || deviceCA.getKeyUsage().length<6 || !deviceCA.getKeyUsage()[5])throw new SecurityException("device CA lacks certificate signing authority");
        KeyStore trusted=KeyStore.getInstance(KeyStore.getDefaultType());trusted.load(null);trusted.setCertificateEntry("control-https-ca",httpsCA);
        TrustManagerFactory trust=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());trust.init(trusted);
        SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(null,trust.getTrustManagers(),null);
        KeyPair pair=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] spki=pair.getPublic().getEncoded();
        if(spki.length!=ED25519_SPKI_PREFIX.length+32 || !Arrays.equals(Arrays.copyOf(spki,ED25519_SPKI_PREFIX.length),ED25519_SPKI_PREFIX))throw new SecurityException("unexpected public key encoding");
        byte[] raw=Arrays.copyOfRange(spki,ED25519_SPKI_PREFIX.length,spki.length);
        Signature signing=Signature.getInstance("Ed25519");signing.initSign(pair.getPrivate());signing.update("aegis-v4-enrollment-v1\0".getBytes(StandardCharsets.UTF_8));signing.update(token.getBytes(StandardCharsets.US_ASCII));
        byte[] body=new JSONObject().put("token",token).put("public_key",b64(raw)).put("signature",b64(signing.sign())).toString().getBytes(StandardCharsets.UTF_8);
        URL target=new URL(base,"/v4/enroll");
        HttpsURLConnection conn=(HttpsURLConnection)target.openConnection(Proxy.NO_PROXY);
        conn.setSSLSocketFactory(ssl.getSocketFactory());conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(15000);conn.setRequestMethod("POST");conn.setDoOutput(true);conn.setFixedLengthStreamingMode(body.length);conn.setRequestProperty("Content-Type","application/json");
        try {
            try(java.io.OutputStream out=conn.getOutputStream()){out.write(body);}
            if(conn.getResponseCode()!=201)throw new SecurityException("enrollment rejected, HTTP "+conn.getResponseCode());
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();
            try(InputStream in=conn.getInputStream()){byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(bytes.size()+n>65536)throw new SecurityException("response too large");bytes.write(buf,0,n);}}
            JSONObject result=new JSONObject(bytes.toString("UTF-8"));
            String id=result.getString("id");
            if(!id.matches("[0-9a-f]{32}") || !"client".equals(result.getString("role")))throw new SecurityException("invalid issued identity");
            X509Certificate cert=certificate(result.getString("certificate_pem"));cert.checkValidity();cert.verify(deviceCA.getPublicKey());
            if(!cert.getIssuerX500Principal().equals(deviceCA.getSubjectX500Principal()) || !cert.getSubjectX500Principal().equals(new X500Principal("CN="+id)) || !Arrays.equals(cert.getPublicKey().getEncoded(),spki) || cert.getBasicConstraints()>=0 || cert.getExtendedKeyUsage()==null || !cert.getExtendedKeyUsage().contains("1.3.6.1.5.5.7.3.2"))throw new SecurityException("issued certificate does not match client request");
            boolean[] usage=cert.getKeyUsage();if(usage==null || usage.length==0 || !usage[0])throw new SecurityException("certificate lacks digital signature usage");
            KeyStore store=KeyStore.getInstance("PKCS12");store.load(null,password);store.setKeyEntry("aegis",pair.getPrivate(),password,new Certificate[]{cert,deviceCA});
            // Never intentionally overwrite an existing identity. Enrollment should be done while disconnected.
            if(identity.exists())throw new IllegalStateException("identity appeared during enrollment");
            AtomicFile file=new AtomicFile(identity);FileOutputStream out=file.startWrite();
            try{store.store(out,password);file.finishWrite(out);}catch(Exception e){file.failWrite(out);throw e;}
            return id;
        } finally { conn.disconnect();Arrays.fill(body,(byte)0); }
    }
}
