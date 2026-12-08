package ai.aegis.v4;

import android.net.InetAddresses;
import android.net.VpnService;
import android.util.Base64;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/** Fresh signed router status over a separately protected HTTPS connection. */
public final class SignedStatusAuthorizer implements DirectHomeSession.Authorizer {
    private final VpnService service;
    private final InetAddress statusAddress;
    private final int port;
    private final String host, routerId;
    private final X509Certificate deviceCa;
    private final SSLContext context;

    public SignedStatusAuthorizer(VpnService service, String numericAddress, int port,
                                  String statusHost, String routerId,
                                  X509Certificate statusHttpsCa, X509Certificate deviceCa) throws Exception {
        if (service==null || port<1 || port>65535 || statusHost==null ||
                !statusHost.matches("[A-Za-z0-9.-]{1,253}") || routerId==null ||
                !routerId.matches("[0-9a-f]{32}") || statusHttpsCa==null || deviceCa==null)
            throw new IllegalArgumentException("invalid status configuration");
        if (deviceCa.getBasicConstraints()<0 || deviceCa.getKeyUsage()==null || deviceCa.getKeyUsage().length<6 || !deviceCa.getKeyUsage()[5])
            throw new IllegalArgumentException("device signing certificate must be a CA");
        this.service=service;this.statusAddress=InetAddresses.parseNumericAddress(numericAddress);
        this.port=port;this.host=statusHost;this.routerId=routerId;this.deviceCa=deviceCa;
        KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null);
        trust.setCertificateEntry("status-ca",statusHttpsCa);
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
        context=SSLContext.getInstance("TLS");context.init(null,tm.getTrustManagers(),null);
    }
    @Override public void verifyRouter(X509Certificate router) throws Exception {
        deviceCa.checkValidity();router.checkValidity();
        try(Socket raw=new Socket()) {
            if(!service.protect(raw)) throw new SecurityException("status socket not protected");
            raw.connect(new InetSocketAddress(statusAddress,port),5000);raw.setSoTimeout(5000);
            try(SSLSocket tls=(SSLSocket)context.getSocketFactory().createSocket(raw,host,port,false)) {
                SSLParameters p=tls.getSSLParameters();p.setEndpointIdentificationAlgorithm("HTTPS");p.setProtocols(new String[]{"TLSv1.3"});tls.setSSLParameters(p);tls.startHandshake();
                OutputStream out=tls.getOutputStream();out.write(("GET /v4/device-status/"+routerId+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\nAccept: application/json\r\n\r\n").getBytes(StandardCharsets.US_ASCII));out.flush();
                InputStream in=tls.getInputStream();ByteArrayOutputStream header=new ByteArrayOutputStream();int last=0;
                while(header.size()<8192){int c=in.read();if(c<0)throw new SecurityException("truncated HTTP header");header.write(c);last=(last<<8)|c;if(last==0x0d0a0d0a)break;}
                if(last!=0x0d0a0d0a)throw new SecurityException("HTTP header too large");
                String[] lines=header.toString("US-ASCII").split("\r\n");if(lines.length==0||!lines[0].matches("HTTP/1\\.[01] 200( .*)?"))throw new SecurityException("status service rejected request");
                int length=-1;for(int i=1;i<lines.length;i++){int at=lines[i].indexOf(':');if(at<1)continue;String k=lines[i].substring(0,at).trim();String v=lines[i].substring(at+1).trim();if(k.equalsIgnoreCase("Transfer-Encoding"))throw new SecurityException("transfer encoding not supported");if(k.equalsIgnoreCase("Content-Length")){if(length!=-1)throw new SecurityException("duplicate length");length=Integer.parseInt(v);}}
                if(length<1||length>8192)throw new SecurityException("invalid status body length");byte[] bytes=new byte[length];new DataInputStream(in).readFully(bytes);
                JSONObject envelope=new JSONObject(new String(bytes,StandardCharsets.UTF_8));byte[] payload=Base64.decode(envelope.getString("payload"),Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING);byte[] signature=Base64.decode(envelope.getString("signature"),Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING);
                if(payload.length>4096||signature.length!=64)throw new SecurityException("invalid status envelope");
                Signature verifier=Signature.getInstance("Ed25519");verifier.initVerify(deviceCa.getPublicKey());verifier.update("aegis-v4-device-status-v1\0".getBytes(StandardCharsets.UTF_8));verifier.update(payload);if(!verifier.verify(signature))throw new SecurityException("invalid status signature");
                JSONObject claim=new JSONObject(new String(payload,StandardCharsets.UTF_8));long now=System.currentTimeMillis()/1000L;long issued=claim.getLong("issued"),expires=claim.getLong("expires");
                StringBuilder hex=new StringBuilder();for(byte b:MessageDigest.getInstance("SHA-256").digest(router.getEncoded()))hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
                if(!routerId.equals(claim.getString("id"))||!"router".equals(claim.getString("role"))||claim.getBoolean("revoked")||!hex.toString().equals(claim.getString("cert_sha256"))||issued>now+5||expires<=now||expires<=issued||expires-issued>45)throw new SecurityException("invalid, expired or revoked router status");
            }
        }
    }
}
