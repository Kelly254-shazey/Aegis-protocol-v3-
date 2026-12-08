package ai.aegis.v4;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** A single observation, not a comprehensive leak or downstream test. */
final class HomeEgressCheck {
    static boolean matches(Context context,String observerHost,int port,X509Certificate ca,String expectedIp)throws Exception {
        if(observerHost==null||!observerHost.matches("[A-Za-z0-9.-]{1,253}")||port<1||port>65535||expectedIp==null)throw new IllegalArgumentException("invalid observer");
        // Require an Android network explicitly reported as VPN; do not fall
        // back to the ordinary active network when the tunnel is unavailable.
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        Network network=cm.getActiveNetwork();if(network==null)throw new IllegalStateException("no active network");
        NetworkCapabilities caps=cm.getNetworkCapabilities(network);if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IllegalStateException("active VPN network unavailable");
        KeyStore trust=KeyStore.getInstance(KeyStore.getDefaultType());trust.load(null);trust.setCertificateEntry("observer-ca",ca);
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
        SSLContext tls=SSLContext.getInstance("TLS");tls.init(null,tm.getTrustManagers(),null);
        URL url=new URL("https",observerHost,port,"/v4/egress");
        HttpsURLConnection conn=(HttpsURLConnection)network.openConnection(url);conn.setSSLSocketFactory(tls.getSocketFactory());conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(5000);conn.setReadTimeout(5000);
        try {if(conn.getResponseCode()!=200)throw new IllegalStateException("observer request failed");
            ByteArrayOutputStream out=new ByteArrayOutputStream();try(InputStream in=conn.getInputStream()){byte[] b=new byte[512];int n,total=0;while((n=in.read(b))!=-1){total+=n;if(total>4096)throw new IllegalStateException("observer response too large");out.write(b,0,n);}}
            String got=new JSONObject(out.toString("UTF-8")).getString("observed_ip");
            // Numeric parsing only: never perform a DNS lookup for either value.
            return android.net.InetAddresses.parseNumericAddress(got).equals(android.net.InetAddresses.parseNumericAddress(expectedIp));
        } finally {conn.disconnect();}
    }
}
