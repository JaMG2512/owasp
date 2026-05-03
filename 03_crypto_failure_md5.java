// Vulnerable version
public String hashPassword(String password) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(password.getBytes());
    byte[] digest = md.digest();
    return DatatypeConverter.printHexBinary(digest);
}

// Secure version using BCrypt
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class PasswordService {
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String hashPasswordSecure(String password) {
        return encoder.encode(password);
    }

    public boolean verifyPassword(String password, String storedHash) {
        return encoder.matches(password, storedHash);
    }
}
