package ai.aegis.v4;

import org.junit.Test;
import javax.net.ssl.SSLContext;
import static org.junit.Assert.assertThrows;

public class DirectHomeSessionConfigTest {
    private DirectHomeSession.Config validConfig() {
        DirectHomeSession.Config config = new DirectHomeSession.Config();
        config.endpointHost = "192.0.2.10";
        config.endpointPort = 443;
        config.tlsServerName = "home.aegis.invalid";
        config.clientIPv4 = "10.77.77.2";
        config.clientPrefixLength = 32;
        config.dnsIPv4 = "10.77.77.1";
        return config;
    }

    @Test
    public void acceptsValidDirectConfig() {
        validConfig().validateBasic();
    }

    @Test
    public void rejectsMissingHomeAddress() {
        DirectHomeSession.Config config = validConfig();
        config.endpointHost = "";
        assertThrows(IllegalArgumentException.class, config::validateBasic);
    }

    @Test
    public void rejectsInvalidDirectPort() {
        DirectHomeSession.Config config = validConfig();
        config.endpointPort = 70000;
        assertThrows(IllegalArgumentException.class, config::validateBasic);
    }

    @Test
    public void rejectsInvalidIpv6Prefix() {
        DirectHomeSession.Config config = validConfig();
        config.clientIPv6 = "fd00:77:77::2";
        config.clientIPv6PrefixLength = 129;
        assertThrows(IllegalArgumentException.class, config::validateBasic);
    }

    @Test
    public void rejectsIncompleteRelayConfig() {
        DirectHomeSession.Config config = validConfig();
        config.relayEnabled = true;
        config.relayHost = "192.0.2.20";
        config.relayServerName = "relay.aegis.invalid";
        config.relayPort = 443;
        assertThrows(IllegalArgumentException.class, config::validateBasic);
    }

    @Test
    public void rejectsWrongLengthRelaySecret() throws Exception {
        DirectHomeSession.Config config = validConfig();
        config.relayEnabled = true;
        config.relayHost = "192.0.2.20";
        config.relayServerName = "relay.aegis.invalid";
        config.relayPort = 443;
        config.relayContext = SSLContext.getInstance("TLS");
        config.relaySecret = new byte[31];
        assertThrows(IllegalArgumentException.class, config::validateBasic);
    }

    @Test
    public void acceptsCompleteRelayConfig() throws Exception {
        DirectHomeSession.Config config = validConfig();
        config.relayEnabled = true;
        config.relayHost = "192.0.2.20";
        config.relayServerName = "relay.aegis.invalid";
        config.relayPort = 443;
        config.relayContext = SSLContext.getInstance("TLS");
        config.relaySecret = new byte[32];
        config.validateBasic();
    }
}
