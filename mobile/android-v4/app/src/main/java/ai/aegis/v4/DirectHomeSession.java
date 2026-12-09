package ai.aegis.v4;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Android 13+ direct-home packet transport component, not a complete app.
 * The host app must supply a correctly configured mTLS SSLContext, implement
 * signed-status verification, manage permissions/foreground lifecycle, and
 * verify egress. This component does not share traffic from Android tethering.
 */
public final class DirectHomeSession implements Closeable {
    public interface Authorizer {
        // Must check the exact router certificate against fresh signed status;
        // network traffic used for this check must avoid recursive routing.
        void verifyRouter(X509Certificate router) throws Exception;
    }
    public interface Listener {
        void onStopped(Exception reason);
        default void onVpnEstablished(DirectHomeSession session) {}
    }
    public static final class Config {
        public String endpointHost;
        public int endpointPort;
        public String tlsServerName;
        public String clientIPv4;
        public int clientPrefixLength;
        public String dnsIPv4;
        public String clientIPv6;
        public int clientIPv6PrefixLength;
        public boolean relayEnabled;
        public String relayHost, relayServerName;
        public int relayPort;
        public SSLContext relayContext;
        public byte[] relaySecret;
        public void validateBasic() {
            if (endpointHost == null || endpointHost.isEmpty() ||
                    tlsServerName == null || tlsServerName.isEmpty() ||
                    clientIPv4 == null || clientIPv4.isEmpty() ||
                    dnsIPv4 == null || dnsIPv4.isEmpty() ||
                    endpointPort < 1 || endpointPort > 65535 ||
                    clientPrefixLength < 0 || clientPrefixLength > 32) {
                throw new IllegalArgumentException("invalid direct connection configuration");
            }
            if (clientIPv6 != null && !clientIPv6.isEmpty() &&
                    (clientIPv6PrefixLength < 0 || clientIPv6PrefixLength > 128)) {
                throw new IllegalArgumentException("invalid IPv6 prefix");
            }
            if (relayEnabled && (relayHost == null || relayHost.isEmpty() ||
                    relayServerName == null || relayServerName.isEmpty() ||
                    relayPort < 1 || relayPort > 65535 || relayContext == null ||
                    relaySecret == null || relaySecret.length != 32)) {
                throw new IllegalArgumentException("invalid relay configuration");
            }
        }
    }

    private final VpnService service;
    private final Authorizer authorizer;
    private final Listener listener;
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final ScheduledExecutorService monitor = Executors.newSingleThreadScheduledExecutor();
    private final Object resources = new Object();
    private Socket raw;
    private SSLSocket tls;
    private ParcelFileDescriptor tun;
    private X509Certificate router;

    public DirectHomeSession(VpnService service, Authorizer authorizer, Listener listener) {
        if (service == null || authorizer == null || listener == null) throw new IllegalArgumentException("dependencies required");
        this.service=service; this.authorizer=authorizer; this.listener=listener;
    }

    /** Call on a worker thread only after VpnService.prepare has succeeded. */
    public void start(Config c, SSLContext context) throws Exception {
        if (c == null || context == null || stopped.get())
            throw new IllegalArgumentException("invalid configuration");
        try {
            c.validateBasic();
            // Protect the exact socket that carries the TLS session, before connect.
            registerRaw(new Socket());
            if (!service.protect(raw)) throw new IOException("Android refused to protect transport socket");
            if(c.relayEnabled && (c.relayHost==null || c.relayServerName==null || c.relayPort<1 || c.relayPort>65535 || c.relayContext==null || c.relaySecret==null || c.relaySecret.length!=32)) throw new IllegalArgumentException("invalid relay configuration");

            VpnService.Builder b=service.new Builder();
            b.setSession("Aegis Home v4").setMtu(1280).setBlocking(true)
                    .addAddress(c.clientIPv4,c.clientPrefixLength).addRoute("0.0.0.0",0)
                    .addDnsServer(c.dnsIPv4);
            if(c.clientIPv6!=null && !c.clientIPv6.isEmpty()) {
                b.addAddress(c.clientIPv6,c.clientIPv6PrefixLength).addRoute("::",0);
            }
            // Install the default routes before any network handshake. Until
            // the authenticated tunnel is ready, packets block on this TUN.
            ParcelFileDescriptor established=b.establish();
            if (established==null) throw new IOException("Android did not establish packet interface");
            registerTun(established);
            listener.onVpnEstablished(this);

            raw.connect(new InetSocketAddress(c.relayEnabled?c.relayHost:c.endpointHost, c.relayEnabled?c.relayPort:c.endpointPort), 15000);
            raw.setSoTimeout(15000);
            Socket carrier=raw;
            if(c.relayEnabled) {
                SSLSocket outer=(SSLSocket)c.relayContext.getSocketFactory().createSocket(raw,c.relayServerName,c.relayPort,true);
                SSLParameters outerParameters=outer.getSSLParameters();outerParameters.setEndpointIdentificationAlgorithm("HTTPS");outerParameters.setProtocols(new String[]{"TLSv1.3"});outerParameters.setApplicationProtocols(new String[]{"aegis-relay-v4"});outer.setSSLParameters(outerParameters);outer.startHandshake();
                if(!"aegis-relay-v4".equals(outer.getApplicationProtocol()))throw new IOException("relay ALPN mismatch");
                byte[] header=new byte[42];header[0]=1;header[1]=2;long now=System.currentTimeMillis()/1000L;for(int i=9;i>=2;i--){header[i]=(byte)now;now>>>=8;}byte[] nonce=new byte[32];new SecureRandom().nextBytes(nonce);System.arraycopy(nonce,0,header,10,32);
                Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(c.relaySecret,"HmacSHA256"));byte[] tag=mac.doFinal(header);DataOutputStream out=new DataOutputStream(outer.getOutputStream());out.write(header);out.write(tag);out.flush();
                outer.setSoTimeout(75000);if(outer.getInputStream().read()!=1)throw new IOException("relay pairing failed");outer.setSoTimeout(15000);carrier=outer;
            }
            registerTLS((SSLSocket) context.getSocketFactory().createSocket(carrier, c.tlsServerName, c.endpointPort, true));
            SSLParameters params=tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setProtocols(new String[]{"TLSv1.3"});
            params.setApplicationProtocols(new String[]{"aegis-ip-stream-v4"});
            tls.setSSLParameters(params);
            tls.startHandshake();
            if (!"aegis-ip-stream-v4".equals(tls.getApplicationProtocol())) throw new IOException("ALPN mismatch");
            router=(X509Certificate)tls.getSession().getPeerCertificates()[0];
            authorizer.verifyRouter(router);
            tls.setSoTimeout(0);
            final FileInputStream fromTun=new FileInputStream(tun.getFileDescriptor());
            final FileOutputStream toTun=new FileOutputStream(tun.getFileDescriptor());
            final DataInputStream fromHome=new DataInputStream(tls.getInputStream());
            final DataOutputStream toHome=new DataOutputStream(tls.getOutputStream());
            new Thread(() -> {
                byte[] buffer=new byte[1280];
                try { while (!stopped.get()) { int n=fromTun.read(buffer); if(n<=0) throw new IOException("TUN closed");
                    toHome.writeShort(n); toHome.write(buffer,0,n); toHome.flush(); } }
                catch(Exception e){ fail(e); }
            },"aegis-v4-outbound").start();
            new Thread(() -> {
                try { while (!stopped.get()) { int n=fromHome.readUnsignedShort(); if(n==0||n>1280) throw new IOException("invalid packet frame");
                    byte[] packet=new byte[n];fromHome.readFully(packet);toTun.write(packet); } }
                catch(Exception e){ fail(e); }
            },"aegis-v4-inbound").start();
            monitor.scheduleWithFixedDelay(() -> { try { authorizer.verifyRouter(router); } catch(Exception e) { fail(e); } },15,15,TimeUnit.SECONDS);
        } catch(Exception e) { fail(e); throw e; }
        finally { if(c.relaySecret!=null)Arrays.fill(c.relaySecret,(byte)0); }
    }
    private void fail(Exception e) {
        if (stopped.compareAndSet(false,true)) {
            // Preserve the established blocking VPN TUN across transport loss.
            // Closing it would remove 0/0 routes and allow traffic to use the
            // untrusted underlay while the worker retries.
            cleanup(false);
            listener.onStopped(e);
        }
    }
    // Register each resource under the same lock used by cleanup. If stop raced
    // with construction, close the newly created resource instead of leaking it.
    private void registerRaw(Socket s) throws IOException { synchronized(resources) { if(stopped.get()) { s.close(); throw new IOException("session stopped"); } raw=s; } }
    private void registerTLS(SSLSocket s) throws IOException { synchronized(resources) { if(stopped.get()) { s.close(); throw new IOException("session stopped"); } tls=s; } }
    private void registerTun(ParcelFileDescriptor p) throws IOException { synchronized(resources) { if(stopped.get()) { p.close(); throw new IOException("session stopped"); } tun=p; } }
    private void cleanup() { cleanup(true); }
    private void cleanup(boolean closeTun) {
        monitor.shutdownNow();
        Socket r; SSLSocket t; ParcelFileDescriptor p;
        synchronized(resources) { r=raw; t=tls; p=tun; }
        try {if(t!=null)t.close();}catch(IOException ignored){}
        try {if(r!=null)r.close();}catch(IOException ignored){}
        if(closeTun) {
           try {if(p!=null)p.close();}catch(IOException ignored){}
        }
    }
    @Override public void close() { stopped.set(true); cleanup(true); }
}
