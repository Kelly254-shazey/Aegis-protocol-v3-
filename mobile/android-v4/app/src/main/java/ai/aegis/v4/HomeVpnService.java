package ai.aegis.v4;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.IBinder;
import org.json.JSONObject;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Owner-device access only. Android hotspot/tethering is not implemented. */
public final class HomeVpnService extends VpnService {
    public static final String CONNECT="ai.aegis.v4.CONNECT", DISCONNECT="ai.aegis.v4.DISCONNECT", PASSWORD="identity_password";
    private static final String CHANNEL="aegis-home-v4";
    private static final int NOTIFICATION=4101;
    private final AtomicBoolean running=new AtomicBoolean(false);
    private volatile DirectHomeSession session;
    private volatile DirectHomeSession pendingSession;
    private final Object sessionsLock=new Object();
    private volatile Thread worker;
    private NotificationManager notifications;
    @Override public void onCreate(){super.onCreate();notifications=getSystemService(NotificationManager.class);notifications.createNotificationChannel(new NotificationChannel(CHANNEL,"Aegis Home connection",NotificationManager.IMPORTANCE_LOW));}
    @Override public int onStartCommand(Intent intent,int flags,int id){
        if(intent==null||DISCONNECT.equals(intent.getAction())){stopConnection();stopSelf();return START_NOT_STICKY;}
        if(!CONNECT.equals(intent.getAction())){stopSelf();return START_NOT_STICKY;}
        startForeground(NOTIFICATION,notification("Connecting; home egress unverified"));
        Thread previous=worker;
        if(previous!=null && previous.isAlive()) { update("Previous connection is still stopping; wait before reconnecting"); return START_NOT_STICKY; }
        if(!running.compareAndSet(false,true))return START_NOT_STICKY;
        String s=intent.getStringExtra(PASSWORD);intent.removeExtra(PASSWORD);char[] password=s==null?new char[0]:s.toCharArray();
        worker=new Thread(()->work(password),"aegis-v4-service");worker.start();return START_NOT_STICKY;
    }
    private void work(char[] password){
        int delay=2;
        try {
            byte[] jsonBytes=Files.readAllBytes(new java.io.File(getFilesDir(),"home.json").toPath());if(jsonBytes.length>65536)throw new IllegalArgumentException("config too large");
            JSONObject json=new JSONObject(new String(jsonBytes,StandardCharsets.UTF_8));
            X509Certificate deviceCa=parseCert(json.getString("device_ca_pem"));X509Certificate statusCa=parseCert(json.getString("status_https_ca_pem"));
            KeyStore keys=KeyStore.getInstance("PKCS12");try(FileInputStream in=openFileInput("identity.p12")){keys.load(in,password);}
            KeyManagerFactory km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());km.init(keys,password);Arrays.fill(password,'\0');
            KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null);trust.setCertificateEntry("device-ca",deviceCa);
            TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
            SSLContext tls=SSLContext.getInstance("TLS");tls.init(km.getKeyManagers(),tm.getTrustManagers(),null);
            DirectHomeSession.Config config=new DirectHomeSession.Config();config.endpointHost=json.getString("home_host");config.endpointPort=json.getInt("home_port");config.tlsServerName=json.getString("home_server_name");config.clientIPv4=json.getString("client_ipv4");config.clientPrefixLength=json.getInt("client_prefix_length");config.dnsIPv4=json.getString("dns_ipv4");
            config.clientIPv6=json.optString("client_ipv6", "");config.clientIPv6PrefixLength=json.optInt("client_ipv6_prefix_length",128);
            config.relayEnabled=json.optBoolean("relay_enabled",false);
            if(config.relayEnabled) {
                config.relayHost=json.getString("relay_host");config.relayPort=json.getInt("relay_port");config.relayServerName=json.getString("relay_server_name");
                X509Certificate relayCa=parseCert(json.getString("relay_ca_pem"));KeyStore relayTrust=KeyStore.getInstance(KeyStore.getDefaultType());relayTrust.load(null);relayTrust.setCertificateEntry("relay-ca",relayCa);
                TrustManagerFactory relayTM=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());relayTM.init(relayTrust);
                config.relayContext=SSLContext.getInstance("TLS");config.relayContext.init(km.getKeyManagers(),relayTM.getTrustManagers(),null);
            }
            String routerId=json.getString("router_id");
            SignedStatusAuthorizer auth=new SignedStatusAuthorizer(this,json.getString("status_numeric_ip"),json.getInt("status_port"),json.getString("status_server_name"),routerId,statusCa,deviceCa);
            while(running.get()) {
                CountDownLatch stopped=new CountDownLatch(1);
                DirectHomeSession attempt=new DirectHomeSession(this,auth,new DirectHomeSession.Listener() {
                    @Override public void onStopped(Exception reason) { stopped.countDown(); }
                    @Override public void onVpnEstablished(DirectHomeSession established) {
                        synchronized(sessionsLock) {
                            if(!running.get()) {
                                established.close();
                                return;
                            }
                            DirectHomeSession previous=session;
                            session=established;
                            pendingSession=null;
                            if(previous!=null && previous!=established)previous.close();
                        }
                    }
                });
                synchronized(sessionsLock) { pendingSession=attempt; }
                long started=android.os.SystemClock.elapsedRealtime();
                if(!running.get()){attempt.close();session=null;break;}
                try {if(config.relayEnabled)config.relaySecret=RelaySecretStore.load(this);update("Connecting; home egress unverified");attempt.start(config,tls);
                    if(stopped.getCount()>0){
                        update("Tunnel established; checking home egress");
                        try {
                            String expected=json.optString("expected_home_ipv4","");
                            boolean matched=!expected.isEmpty() && HomeEgressCheck.matches(this,json.getString("status_server_name"),json.getInt("status_port"),statusCa,expected);
                            if(stopped.getCount()>0)update(matched?"One IPv4 egress observation matched home":"Tunnel established; home egress unverified or mismatched");
                        } catch(Exception ignored){if(stopped.getCount()>0)update("Tunnel established; home egress unverified");}
                    }
                    stopped.await();update("Connection lost; retrying. Traffic remains blocked by the VPN until reconnect. Enable Always-on VPN and block connections for protection if the service stops.");}
                catch(InterruptedException e){Thread.currentThread().interrupt();break;}
                catch(Exception e){
                    update(session!=null
                            ?"Connection unavailable; retrying. Traffic remains blocked by the VPN."
                            :"VPN unavailable; traffic may use the underlay. Enable Always-on VPN and block connections.");
                }
                finally {
                    synchronized(sessionsLock) {
                        if(pendingSession==attempt)pendingSession=null;
                        if(!running.get()) {
                            attempt.close();
                            if(session==attempt)session=null;
                        } else if(session!=attempt) {
                            // Failed before replacing the previous VPN interface.
                            attempt.close();
                        }
                    }
                }
                if(!running.get())break;
                if(android.os.SystemClock.elapsedRealtime()-started>300000)delay=2;
                try{Thread.sleep(delay*1000L);}catch(InterruptedException e){Thread.currentThread().interrupt();break;}
                delay=Math.min(delay*2,60);
            }
        } catch(Exception e) {update("Configuration or identity error; connection stopped");}
        finally {Arrays.fill(password,'\0');running.set(false);session=null;stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();}
    }
    private X509Certificate parseCert(String pem)throws Exception{return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));}
    private Notification notification(String text){
        Intent stop=new Intent(this,HomeVpnService.class);stop.setAction(DISCONNECT);
        PendingIntent pending=PendingIntent.getService(this,1,stop,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this,CHANNEL).setContentTitle("Aegis Home v4").setContentText(text).setSmallIcon(android.R.drawable.stat_sys_warning).setOngoing(true).addAction(new Notification.Action.Builder(null,"Disconnect",pending).build()).build();
    }
    private void update(String text){if(running.get())notifications.notify(NOTIFICATION,notification(text));}
    private void stopConnection(){
        running.set(false);
        DirectHomeSession active;
        DirectHomeSession pending;
        synchronized(sessionsLock) {
            active=session;
            pending=pendingSession;
            session=null;
            pendingSession=null;
        }
        if(active!=null)active.close();
        if(pending!=null&&pending!=active)pending.close();
        Thread t=worker;if(t!=null)t.interrupt();
    }
    @Override public void onRevoke(){stopConnection();stopSelf();super.onRevoke();}
    @Override public void onDestroy(){stopConnection();super.onDestroy();}
    @Override public IBinder onBind(Intent intent){return super.onBind(intent);}
}
