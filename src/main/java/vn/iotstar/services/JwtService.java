package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

@Service
public class JwtService {

    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String TOKEN_TYPE_ACCESS = "ACCESS";
    public static final String TOKEN_TYPE_REFRESH = "REFRESH";

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.refresh-expiration-time}")
    private long refreshExpiration;

    public long getExpirationTime() {
        return jwtExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(Map.of(), userDetails);
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        return buildToken(extraClaims, userDetails, jwtExpiration, TOKEN_TYPE_ACCESS);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        return buildToken(Map.of(), userDetails, refreshExpiration, TOKEN_TYPE_REFRESH);
    }

    private String buildToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expirationMillis,
            String tokenType
    ) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMillis);

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .subject(userDetails.getUsername())
                .issueTime(now)
                .expirationTime(expiryDate)
                .jwtID(UUID.randomUUID().toString())
                .claim(CLAIM_TOKEN_TYPE, tokenType);

        if (extraClaims != null) {
            extraClaims.forEach(claimsBuilder::claim);
        }

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                .type(JOSEObjectType.JWT)
                .build();

        SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
        try {
            JWSSigner signer = new MACSigner(getSecretKeyBytes());
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT token using Nimbus", e);
        }
    }

    public JWTClaimsSet parseAndVerifyClaims(String token) throws ParseException, JOSEException {
        SignedJWT signedJWT = SignedJWT.parse(token);
        JWSVerifier verifier = new MACVerifier(getSecretKeyBytes());
        if (!signedJWT.verify(verifier)) {
            throw new JOSEException("Invalid JWT signature");
        }
        return signedJWT.getJWTClaimsSet();
    }

    public String extractUsername(String token) throws ParseException, JOSEException {
        return extractClaim(token, JWTClaimsSet::getSubject);
    }

    public Date extractExpiration(String token) throws ParseException, JOSEException {
        return extractClaim(token, JWTClaimsSet::getExpirationTime);
    }

    public String extractJwtId(String token) throws ParseException, JOSEException {
        return extractClaim(token, JWTClaimsSet::getJWTID);
    }

    public String extractTokenType(String token) throws ParseException, JOSEException {
        JWTClaimsSet claims = parseAndVerifyClaims(token);
        Object value = claims.getClaim(CLAIM_TOKEN_TYPE);
        return value != null ? value.toString() : null;
    }

    public <T> T extractClaim(String token, Function<JWTClaimsSet, T> claimsResolver)
            throws ParseException, JOSEException {
        JWTClaimsSet claims = parseAndVerifyClaims(token);
        return claimsResolver.apply(claims);
    }

    public boolean isTokenValid(String token, UserDetails userDetails) throws ParseException, JOSEException {
        JWTClaimsSet claims = parseAndVerifyClaims(token);
        String username = claims.getSubject();
        Date expiration = claims.getExpirationTime();
        return username != null
                && username.equals(userDetails.getUsername())
                && expiration != null
                && expiration.after(new Date());
    }

    public boolean isTokenExpired(String token) throws ParseException, JOSEException {
        Date expiration = extractExpiration(token);
        return expiration == null || !expiration.after(new Date());
    }

    public boolean isAccessToken(String token) throws ParseException, JOSEException {
        return TOKEN_TYPE_ACCESS.equals(extractTokenType(token));
    }

    public boolean isRefreshToken(String token) throws ParseException, JOSEException {
        return TOKEN_TYPE_REFRESH.equals(extractTokenType(token));
    }

    private byte[] getSecretKeyBytes() {
        String trimmed = secretKey.trim();
        if (trimmed.matches("^[0-9a-fA-F]+$") && trimmed.length() >= 64 && trimmed.length() % 2 == 0) {
            return HexFormat.of().parseHex(trimmed);
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(trimmed);
            if (decoded.length >= 32) {
                return decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall back to UTF-8 bytes below
        }
        return trimmed.getBytes(StandardCharsets.UTF_8);
    }
}
