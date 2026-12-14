package vn.iotstar.services;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.exception.TokenException;
import vn.iotstar.repository.TokenRepository;

import java.util.Date;
import java.util.List;

@Service
@RequiredArgsConstructor
public class TokenService {

    private final TokenRepository tokenRepository;

    @Transactional
    public Token saveUserToken(User user, String jwtToken, String tokenType, Date expiryDate) {
        Token token = Token.builder()
                .user(user)
                .token(jwtToken)
                .tokenType(tokenType)
                .revoked(false)
                .expired(false)
                .expiryDate(expiryDate)
                .build();
        return tokenRepository.save(token);
    }

    @Transactional
    public void revokeAllUserTokens(User user) {
        List<Token> validUserTokens = tokenRepository.findAllValidTokenByUser(user.getId());
        if (validUserTokens.isEmpty()) {
            return;
        }
        validUserTokens.forEach(token -> {
            token.setExpired(true);
            token.setRevoked(true);
        });
        tokenRepository.saveAll(validUserTokens);
    }

    @Transactional
    public void revokeToken(String jwtToken) {
        Token storedToken = tokenRepository.findByToken(jwtToken)
                .orElseThrow(() -> new TokenException("Token not found in database"));

        storedToken.setExpired(true);
        storedToken.setRevoked(true);
        tokenRepository.save(storedToken);

        // Revoke all other active tokens of the same user (e.g. paired refresh/access token)
        if (storedToken.getUser() != null) {
            revokeAllUserTokens(storedToken.getUser());
        }
    }

    public boolean isTokenActiveInDatabase(String jwtToken) {
        return tokenRepository.findByToken(jwtToken)
                .map(token -> !token.isExpired()
                        && !token.isRevoked()
                        && token.getExpiryDate() != null
                        && token.getExpiryDate().after(new Date()))
                .orElse(false);
    }

    public Token validateActiveTokenInDatabase(String jwtToken) {
        Token storedToken = tokenRepository.findByToken(jwtToken)
                .orElseThrow(() -> new TokenException("Token does not exist in database"));
        if (storedToken.isRevoked()) {
            throw new TokenException("Token has been revoked");
        }
        if (storedToken.isExpired() || storedToken.getExpiryDate() == null
                || !storedToken.getExpiryDate().after(new Date())) {
            throw new TokenException("Token has expired");
        }
        return storedToken;
    }
}
