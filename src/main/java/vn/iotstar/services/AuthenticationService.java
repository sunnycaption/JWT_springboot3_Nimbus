package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.User;
import vn.iotstar.exception.TokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

import java.text.ParseException;
import java.util.Date;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final TokenService tokenService;

    @Transactional
    public User signup(RegisterUserModel input) {
        if (userRepository.findByEmail(input.getEmail()).isPresent()) {
            throw new IllegalArgumentException("Email already exists: " + input.getEmail());
        }

        User user = User.builder()
                .fullName(input.getFullName())
                .email(input.getEmail())
                .password(passwordEncoder.encode(input.getPassword()))
                .images("/images/default-avatar.svg")
                .build();

        return userRepository.save(user);
    }

    @Transactional
    public LoginResponse authenticate(LoginUserModel input) throws ParseException, JOSEException {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        input.getEmail(),
                        input.getPassword()
                )
        );

        User user = userRepository.findByEmail(input.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        tokenService.revokeAllUserTokens(user);
        return issueAndPersistTokens(user);
    }

    @Transactional
    public LoginResponse refreshToken(RefreshTokenRequest request) throws ParseException, JOSEException {
        String refreshToken = request.getRefreshToken();
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new TokenException("Refresh token must not be empty");
        }

        if (!jwtService.isRefreshToken(refreshToken)) {
            throw new TokenException("Provided token is not a refresh token");
        }

        String userEmail = jwtService.extractUsername(refreshToken);
        if (userEmail == null) {
            throw new TokenException("Invalid refresh token subject");
        }

        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new TokenException("User not found for refresh token"));

        if (!jwtService.isTokenValid(refreshToken, user)) {
            throw new TokenException("Refresh token signature or expiration is invalid");
        }

        tokenService.validateActiveTokenInDatabase(refreshToken);

        // Rotate both access token and refresh token, revoking previous active tokens
        tokenService.revokeAllUserTokens(user);
        return issueAndPersistTokens(user);
    }

    @Transactional
    public void logout(String bearerToken) {
        if (bearerToken == null || bearerToken.isBlank()) {
            throw new TokenException("Missing token for logout");
        }
        String token = bearerToken.startsWith("Bearer ")
                ? bearerToken.substring(7).trim()
                : bearerToken.trim();
        tokenService.revokeToken(token);
    }

    private LoginResponse issueAndPersistTokens(User user) throws ParseException, JOSEException {
        String accessToken = jwtService.generateToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        Date accessExpiry = jwtService.extractExpiration(accessToken);
        Date refreshExpiry = jwtService.extractExpiration(refreshToken);

        tokenService.saveUserToken(user, accessToken, "BEARER", accessExpiry);
        tokenService.saveUserToken(user, refreshToken, "REFRESH", refreshExpiry);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken)
                .expiresIn(jwtService.getExpirationTime())
                .build();
    }
}
