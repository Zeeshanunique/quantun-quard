import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

public class Keys {
    void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        Cipher legacy = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
