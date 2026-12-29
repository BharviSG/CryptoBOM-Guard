import java.security.MessageDigest;

class Sha3Test {

    public static void testAlgorithms()
            throws Exception {

        MessageDigest.getInstance("SHA3-256");

        MessageDigest.getInstance("SHA3-512");

        MessageDigest.getInstance("SHA-256");

        MessageDigest.getInstance("SHA-512");
    }
}