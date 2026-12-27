// Static analysis fixture: do not run.
import java.security.MessageDigest;
import javax.crypto.Cipher;

class JavaInventory {
    void inventory() throws Exception {
        MessageDigest.getInstance("SHA-1");
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}