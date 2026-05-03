// Vulnerable version
if (inputPassword.equals(user.getPassword())) { 
    // Login success
}

// Secure version
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

if (encoder.matches(inputPassword, user.getPasswordHash())) {
    // Login success
} else {
    // Login failed
}
